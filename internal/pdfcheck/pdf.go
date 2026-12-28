package pdfcheck

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"io"
	"strings"
)

const maxDecodedBytes = 128 << 20

type Inspection struct {
	Findings          []string
	Complete          bool
	PasswordProtected bool
}

var activeNames = map[string]struct{}{
	"javascript": {}, "js": {}, "openaction": {}, "aa": {}, "launch": {},
	"embeddedfile": {}, "richmedia": {}, "submitform": {}, "importdata": {},
}

// Inspect finds PDF action and embedded-content names in the document and in
// bounded, supported Flate streams. Unknown stream filters or damaged streams
// make the result incomplete instead of allowing a clean verdict.
func Inspect(data []byte) Inspection {
	if len(data) == 0 || !bytes.Contains(data, []byte("%PDF-")) {
		return Inspection{}
	}
	findings := scanNames(data)
	if containsPDFName(data, "encrypt") {
		return Inspection{Findings: findings, PasswordProtected: true}
	}
	decoded := uint64(0)
	for offset := 0; ; {
		index := bytes.Index(data[offset:], []byte("stream"))
		if index < 0 {
			break
		}
		start := offset + index
		endToken := start + len("stream")
		if !validStreamBoundary(data, start, endToken) {
			offset = endToken
			continue
		}
		streamStart := endToken
		if data[streamStart] == '\r' && streamStart+1 < len(data) && data[streamStart+1] == '\n' {
			streamStart += 2
		} else {
			streamStart++
		}
		endIndex := bytes.Index(data[streamStart:], []byte("endstream"))
		if endIndex < 0 {
			return Inspection{Findings: findings}
		}
		streamEnd := streamStart + endIndex
		streamBytes := trimStreamEOL(data[streamStart:streamEnd])
		objectStart := bytes.LastIndex(data[:start], []byte("<<"))
		objectEnd := bytes.LastIndex(data[:start], []byte(">>"))
		if objectStart < 0 || objectEnd <= objectStart {
			return Inspection{Findings: findings}
		}
		dictionary := data[objectStart:start]
		if isImageOnlyFilter(dictionary) {
			offset = streamEnd + len("endstream")
			continue
		}
		if !hasFlateFilter(dictionary) {
			if hasAnyFilter(dictionary) {
				return Inspection{Findings: findings}
			}
			findings = appendUnique(findings, scanNames(streamBytes)...)
			offset = streamEnd + len("endstream")
			continue
		}
		reader, err := zlib.NewReader(bytes.NewReader(streamBytes))
		if err != nil {
			return Inspection{Findings: findings}
		}
		remaining := maxDecodedBytes - decoded
		inflated, readErr := io.ReadAll(io.LimitReader(reader, int64(remaining)+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || uint64(len(inflated)) > remaining {
			return Inspection{Findings: findings}
		}
		decoded += uint64(len(inflated))
		findings = appendUnique(findings, scanNames(inflated)...)
		offset = streamEnd + len("endstream")
	}
	return Inspection{Findings: findings, Complete: true}
}

func validStreamBoundary(data []byte, start, end int) bool {
	if start > 0 && isNameByte(data[start-1]) {
		return false
	}
	return end < len(data) && (data[end] == '\n' || data[end] == '\r')
}

func trimStreamEOL(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) > 0 && data[len(data)-1] == '\r' {
		data = data[:len(data)-1]
	}
	return data
}

func hasFlateFilter(dictionary []byte) bool {
	return hasPDFName(dictionary, "FlateDecode") || hasPDFName(dictionary, "Fl")
}

func hasAnyFilter(dictionary []byte) bool {
	return hasPDFName(dictionary, "Filter")
}

func isImageOnlyFilter(dictionary []byte) bool {
	if !hasPDFName(dictionary, "Subtype") || !hasPDFName(dictionary, "Image") {
		return false
	}
	return hasPDFName(dictionary, "DCTDecode") || hasPDFName(dictionary, "DCT") || hasPDFName(dictionary, "JPXDecode") || hasPDFName(dictionary, "CCITTFaxDecode") || hasPDFName(dictionary, "JBIG2Decode")
}

func scanNames(data []byte) []string {
	var findings []string
	forEachPDFName(data, func(name string) bool {
		if _, ok := activeNames[name]; ok {
			findings = appendUnique(findings, name)
		}
		return true
	})
	return findings
}

func containsPDFName(data []byte, sought string) bool {
	return hasPDFName(data, sought)
}

func hasPDFName(data []byte, sought string) bool {
	found := false
	forEachPDFName(data, func(name string) bool {
		if name == strings.ToLower(sought) {
			found = true
			return false
		}
		return true
	})
	return found
}

func forEachPDFName(data []byte, visit func(string) bool) {
	for index := 0; index < len(data); index++ {
		if data[index] != '/' {
			continue
		}
		index++
		var name strings.Builder
		tooLong := false
		for index < len(data) && isNameByte(data[index]) {
			if data[index] == '#' && index+2 < len(data) {
				decoded := make([]byte, 1)
				if _, err := hex.Decode(decoded, data[index+1:index+3]); err == nil {
					if name.Len() < 128 {
						name.WriteByte(decoded[0])
					} else {
						tooLong = true
					}
					index += 3
					continue
				}
			}
			if name.Len() < 128 {
				name.WriteByte(data[index])
			} else {
				tooLong = true
			}
			index++
		}
		if !tooLong && !visit(strings.ToLower(name.String())) {
			return
		}
	}
}

func isNameByte(value byte) bool {
	if value <= 0x20 || value >= 0x7f {
		return false
	}
	switch value {
	case '(', ')', '<', '>', '[', ']', '/', '%':
		return false
	default:
		return true
	}
}

func appendUnique(existing []string, values ...string) []string {
	seen := make(map[string]struct{}, len(existing)+len(values))
	for _, value := range existing {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		existing = append(existing, value)
	}
	return existing
}
