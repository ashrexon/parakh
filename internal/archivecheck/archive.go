package archivecheck

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strings"
	"unicode"

	"github.com/ashrexon/parakh/internal/filetype"
	"github.com/ashrexon/parakh/internal/namecheck"
	"github.com/ashrexon/parakh/internal/signature"
)

const (
	MaxFileBytes          uint64 = 200 << 20
	MaxTotalUnpackedBytes uint64 = 1 << 30
	MaxFilesPerArchive           = 5000
	MaxArchiveDepth              = 5
	DefaultSignatureBytes        = 0x8006
)

var (
	ErrLimit     = errors.New("archive resource limit exceeded")
	ErrMalformed = errors.New("archive could not be fully checked")
)

type Limits struct {
	MaxFileBytes          uint64
	MaxTotalUnpackedBytes uint64
	MaxFilesPerArchive    int
	MaxArchiveDepth       int
	SignatureBytes        int
}

var DefaultLimits = Limits{
	MaxFileBytes:          MaxFileBytes,
	MaxTotalUnpackedBytes: MaxTotalUnpackedBytes,
	MaxFilesPerArchive:    MaxFilesPerArchive,
	MaxArchiveDepth:       MaxArchiveDepth,
	SignatureBytes:        DefaultSignatureBytes,
}

type Member struct {
	Name         string              `json:"name"`
	Container    string              `json:"container"`
	Path         string              `json:"path"`
	Type         filetype.Info       `json:"detected_type"`
	Signature    signature.State     `json:"signature,omitempty"`
	SHA256       string              `json:"sha256"`
	NameFindings []namecheck.Finding `json:"name_findings,omitempty"`
	Depth        int                 `json:"depth"`
}

type Report struct {
	Members            []Member `json:"members"`
	Archives           int      `json:"archives_checked"`
	TotalUnpackedBytes uint64   `json:"total_unpacked_bytes"`
}

// Visitor receives a member's decompressed bytes while the bounded archive
// walk is in progress. The data is not retained in Report or written to disk.
type Visitor func(Member, []byte) error

type budget struct {
	used uint64
	lim  Limits
}

// Inspect parses an archive from a ReaderAt. No member is written to disk.
func Inspect(reader io.ReaderAt, size int64, rootName string) (Report, error) {
	return InspectWithLimits(reader, size, rootName, DefaultLimits)
}

// InspectWithLimits makes limit behavior testable with small harmless fixtures.
func InspectWithLimits(reader io.ReaderAt, size int64, rootName string, limits Limits) (Report, error) {
	return InspectWithVisitor(reader, size, rootName, limits, nil)
}

// InspectWithVisitor applies the same limits as Inspect and optionally hands
// each decompressed member to a synchronous visitor before its buffer is freed.
func InspectWithVisitor(reader io.ReaderAt, size int64, rootName string, limits Limits, visitor Visitor) (Report, error) {
	report := Report{Members: []Member{}}
	if !validLimits(limits) || size < 0 || uint64(size) > limits.MaxFileBytes {
		return report, fmt.Errorf("%w: invalid limits or root archive too large", ErrLimit)
	}
	b := budget{lim: limits}
	err := walk(reader, size, safeDisplayName(rootName), 1, &b, &report, visitor)
	report.TotalUnpackedBytes = b.used
	return report, err
}

func validLimits(l Limits) bool {
	return l.MaxFileBytes > 0 && l.MaxFileBytes <= math.MaxInt64 && l.MaxTotalUnpackedBytes > 0 && l.MaxTotalUnpackedBytes <= math.MaxInt64 && l.MaxFilesPerArchive > 0 && l.MaxArchiveDepth > 0 && l.SignatureBytes > 0
}

func walk(reader io.ReaderAt, size int64, parentName string, depth int, b *budget, report *Report, visitor Visitor) error {
	if depth > b.lim.MaxArchiveDepth {
		return fmt.Errorf("%w: nested archive depth exceeded", ErrLimit)
	}
	zr, err := zip.NewReader(reader, size)
	if err != nil {
		return fmt.Errorf("%w: invalid ZIP structure", ErrMalformed)
	}
	report.Archives++
	if len(zr.File) > b.lim.MaxFilesPerArchive {
		return fmt.Errorf("%w: too many entries in one archive", ErrLimit)
	}

	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if entry.UncompressedSize64 > b.lim.MaxFileBytes {
			return fmt.Errorf("%w: archive member exceeds per-file limit", ErrLimit)
		}
		if entry.UncompressedSize64 > b.lim.MaxTotalUnpackedBytes-b.used {
			return fmt.Errorf("%w: total expanded-size limit exceeded", ErrLimit)
		}

		rawBase := path.Base(strings.ReplaceAll(entry.Name, "\\", "/"))
		memberName := parentName + "!" + safeDisplayName(entry.Name)
		prefix, nestedBytes, content, digest, actualSize, err := readMember(entry, rawBase, depth, b, visitor != nil)
		if err != nil {
			return err
		}
		b.used += actualSize
		info := filetype.Detect(rawBase, prefix)
		memberSignature := signature.State("")
		if info.Kind == filetype.WindowsProgram {
			memberSignature = signature.StateFromPEPrefix(prefix, actualSize)
		}
		displayPath := safeDisplayName(entry.Name)
		member := Member{
			Name:         memberName,
			Container:    parentName,
			Path:         displayPath,
			Type:         info,
			Signature:    memberSignature,
			SHA256:       digest,
			NameFindings: namecheck.Check(rawBase),
			Depth:        depth,
		}
		report.Members = append(report.Members, member)
		if visitor != nil {
			if err := visitor(member, content); err != nil {
				return fmt.Errorf("%w: member visitor failed", ErrMalformed)
			}
		}

		if info.Kind == filetype.ZIPArchive {
			if depth >= b.lim.MaxArchiveDepth {
				return fmt.Errorf("%w: nested archive depth exceeded", ErrLimit)
			}
			if err := walk(bytesReader(nestedBytes), int64(len(nestedBytes)), memberName, depth+1, b, report, visitor); err != nil {
				return err
			}
		}
	}
	return nil
}

func readMember(entry *zip.File, name string, depth int, b *budget, capture bool) ([]byte, []byte, []byte, string, uint64, error) {
	remaining := b.lim.MaxTotalUnpackedBytes - b.used
	if entry.UncompressedSize64 > b.lim.MaxFileBytes || entry.UncompressedSize64 > remaining {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member exceeds an unpacked-size limit", ErrLimit)
	}
	reader, err := entry.Open()
	if err != nil {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member cannot be opened", ErrMalformed)
	}
	defer reader.Close()

	prefixLen := b.lim.SignatureBytes
	if uint64(prefixLen) > entry.UncompressedSize64 {
		prefixLen = int(entry.UncompressedSize64)
	}
	prefix := make([]byte, prefixLen)
	n, readErr := io.ReadFull(reader, prefix)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member read failed", ErrMalformed)
	}
	if n != prefixLen {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member size did not match its header", ErrMalformed)
	}
	prefix = prefix[:n]
	info := filetype.Detect(name, prefix)
	if info.Kind == filetype.ZIPArchive && depth >= b.lim.MaxArchiveDepth {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: nested archive depth exceeded", ErrLimit)
	}
	h := sha256.New()
	_, _ = h.Write(prefix)
	var content bytes.Buffer
	if capture && info.Kind != filetype.ZIPArchive {
		_, _ = content.Write(prefix)
	}

	remainingEntry := remaining - uint64(n)
	if info.Kind == filetype.ZIPArchive {
		maxTail := b.lim.MaxFileBytes - uint64(n)
		if remainingEntry < maxTail {
			maxTail = remainingEntry
		}
		tail, err := io.ReadAll(io.LimitReader(reader, int64(maxTail)+1))
		if err != nil {
			return nil, nil, nil, "", 0, fmt.Errorf("%w: nested archive read failed", ErrMalformed)
		}
		actual := uint64(n) + uint64(len(tail))
		if actual > b.lim.MaxFileBytes || actual > remaining {
			return nil, nil, nil, "", 0, fmt.Errorf("%w: nested archive exceeds an unpacked-size limit", ErrLimit)
		}
		if actual != entry.UncompressedSize64 {
			return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member size did not match its header", ErrMalformed)
		}
		_, _ = h.Write(tail)
		data := make([]byte, 0, int(actual))
		data = append(data, prefix...)
		data = append(data, tail...)
		return prefix, data, data, hex.EncodeToString(h.Sum(nil)), actual, nil
	}

	copyLimit := remainingEntry + 1
	if b.lim.MaxFileBytes-uint64(n)+1 < copyLimit {
		copyLimit = b.lim.MaxFileBytes - uint64(n) + 1
	}
	writer := io.Writer(h)
	if capture {
		writer = io.MultiWriter(h, &content)
	}
	actualTail, err := io.Copy(writer, io.LimitReader(reader, int64(copyLimit)))
	if err != nil {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member read failed", ErrMalformed)
	}
	actual := uint64(n) + uint64(actualTail)
	if actual > b.lim.MaxFileBytes || actual > remaining {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member exceeds an unpacked-size limit", ErrLimit)
	}
	if actual != entry.UncompressedSize64 {
		return nil, nil, nil, "", 0, fmt.Errorf("%w: archive member size did not match its header", ErrMalformed)
	}
	return prefix, nil, content.Bytes(), hex.EncodeToString(h.Sum(nil)), actual, nil
}

func safeDisplayName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	var out strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&out, "\\u%04X", r)
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

// bytesReader is kept behind a small helper to make the bounded nested buffer
// explicit at the point it is passed to archive/zip.
func bytesReader(data []byte) io.ReaderAt {
	return bytes.NewReader(data)
}
