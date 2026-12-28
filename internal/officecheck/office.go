package officecheck

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/richardlehane/mscfb"
)

const (
	maxOfficeFileBytes = 200 << 20
	maxOfficeXMLBytes  = 16 << 20
	maxOfficeXMLTotal  = 64 << 20
	maxOfficeEntries   = 5000
)

var ErrIncomplete = errors.New("Office active-content inspection was incomplete")

type Finding struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Inspect checks OOXML package metadata and active-content indicators without
// extracting any member to disk. The caller also runs the shared archive-limit
// checker before treating the document as completely checked.
func Inspect(reader io.ReaderAt, size int64) ([]Finding, error) {
	if reader == nil || size < 0 || size > maxOfficeFileBytes {
		return nil, fmt.Errorf("%w: invalid Office package size", ErrIncomplete)
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Office package", ErrIncomplete)
	}
	if len(archive.File) > maxOfficeEntries {
		return nil, fmt.Errorf("%w: too many Office package parts", ErrIncomplete)
	}

	found := make(map[string]string)
	var total uint64
	for _, part := range archive.File {
		if part.FileInfo().IsDir() {
			continue
		}
		name := strings.ReplaceAll(part.Name, "\\", "/")
		lower := strings.ToLower(name)
		base := lower[strings.LastIndex(lower, "/")+1:]

		if strings.HasSuffix(lower, "/vbaproject.bin") || base == "vbaproject.bin" {
			found["office-macro-project"] = "This Office document contains a VBA macro project."
		}
		if strings.Contains(lower, "/embeddings/") || strings.Contains(lower, "/activex/") {
			found["office-embedded-content"] = "This Office document contains an embedded object or ActiveX component."
		}
		if hiddenPart(part, name) {
			found["office-hidden-part"] = "This Office document contains a hidden package part."
		}

		if !strings.HasSuffix(lower, ".xml") && !strings.HasSuffix(lower, ".rels") {
			continue
		}
		if part.UncompressedSize64 > maxOfficeXMLBytes || part.UncompressedSize64 > maxOfficeXMLTotal-total {
			return findings(found), fmt.Errorf("%w: Office XML part exceeded inspection limits", ErrIncomplete)
		}
		opened, err := part.Open()
		if err != nil {
			return findings(found), fmt.Errorf("%w: Office XML part could not be read", ErrIncomplete)
		}
		content, readErr := io.ReadAll(io.LimitReader(opened, maxOfficeXMLBytes+1))
		closeErr := opened.Close()
		if readErr != nil || closeErr != nil || uint64(len(content)) != part.UncompressedSize64 || len(content) > maxOfficeXMLBytes {
			return findings(found), fmt.Errorf("%w: Office XML part was incomplete", ErrIncomplete)
		}
		total += uint64(len(content))
		if !utf8.Valid(content) {
			return findings(found), fmt.Errorf("%w: Office XML was not valid UTF-8", ErrIncomplete)
		}
		external, xmlErr := hasExternalRelationship(content)
		if xmlErr != nil {
			return findings(found), fmt.Errorf("%w: Office XML could not be parsed", ErrIncomplete)
		}
		if external {
			found["office-external-relationship"] = "This Office document has a relationship to content outside the document."
		}
		lowerContent := bytes.ToLower(content)
		for _, marker := range [][]byte{
			[]byte("ddeauto"), []byte("document_open"), []byte("workbook_open"),
			[]byte("presentation_open"), []byte("autoopen"), []byte("attachedtemplate"),
			[]byte("shell("),
		} {
			if bytes.Contains(lowerContent, marker) {
				found["office-automatic-action"] = "This Office document contains a marker associated with an automatic action."
				break
			}
		}
	}
	return findings(found), nil
}

// InspectLegacy walks only the bounded CFB directory tree used by .doc, .xls,
// and .ppt files. It does not read or execute Office stream contents.
func InspectLegacy(reader io.ReaderAt, size int64) ([]Finding, error) {
	if reader == nil || size < 512 || size > maxOfficeFileBytes {
		return nil, fmt.Errorf("%w: invalid legacy Office file size", ErrIncomplete)
	}
	compound, err := mscfb.New(reader)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid legacy Office compound file", ErrIncomplete)
	}
	if len(compound.File) == 0 || len(compound.File) > maxOfficeEntries {
		return nil, fmt.Errorf("%w: legacy Office directory entry limit exceeded", ErrIncomplete)
	}

	for _, entry := range compound.File {
		if entry == nil {
			return nil, fmt.Errorf("%w: legacy Office directory contains an empty entry", ErrIncomplete)
		}
		if strings.EqualFold(entry.Name, "EncryptedPackage") || strings.EqualFold(entry.Name, "EncryptionInfo") {
			return nil, fmt.Errorf("%w: password-protected legacy Office content cannot be inspected", ErrIncomplete)
		}
		if legacyMacroComponent(entry.Name) {
			return []Finding{{
				Code:    "office-legacy-macro-project",
				Message: "This legacy Office document contains a macro storage area.",
			}}, nil
		}
		for _, parent := range entry.Path {
			if legacyMacroComponent(parent) {
				return []Finding{{
					Code:    "office-legacy-macro-project",
					Message: "This legacy Office document contains a macro storage area.",
				}}, nil
			}
		}
	}
	return nil, nil
}

func legacyMacroComponent(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "vba", "macros", "_vba_project_cur", "vbaproject.bin":
		return true
	default:
		return false
	}
}

func hiddenPart(part *zip.File, name string) bool {
	if part.ExternalAttrs&0x2 != 0 {
		return true
	}
	for _, segment := range strings.Split(name, "/") {
		if strings.HasPrefix(segment, ".") && !strings.EqualFold(segment, ".rels") {
			return true
		}
	}
	return false
}

func hasExternalRelationship(content []byte) (bool, error) {
	if !bytes.Contains(bytes.ToLower(content), []byte("relationships")) {
		return false, nil
	}
	decoder := xml.NewDecoder(bytes.NewReader(content))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		for _, attr := range start.Attr {
			if strings.EqualFold(attr.Name.Local, "TargetMode") && strings.EqualFold(attr.Value, "External") {
				return true, nil
			}
		}
	}
}

func findings(found map[string]string) []Finding {
	order := []string{"office-macro-project", "office-embedded-content", "office-hidden-part", "office-external-relationship", "office-automatic-action"}
	result := make([]Finding, 0, len(found))
	for _, code := range order {
		if message, ok := found[code]; ok {
			result = append(result, Finding{Code: code, Message: message})
		}
	}
	return result
}
