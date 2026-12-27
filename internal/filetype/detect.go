package filetype

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Kind is a coarse content-derived file category. It is not a malware verdict.
type Kind string

const (
	Unknown        Kind = "unknown"
	WindowsProgram Kind = "windows-program"
	ELFProgram     Kind = "elf-program"
	MachOProgram   Kind = "macho-program"
	ZIPArchive     Kind = "zip-archive"
	PDFDocument    Kind = "pdf-document"
	OLEDocument    Kind = "ole-document"
	ISOImage       Kind = "iso-image"
	Shortcut       Kind = "windows-shortcut"
	Script         Kind = "text-script"
	PNGImage       Kind = "png-image"
	JPEGImage      Kind = "jpeg-image"
	GIFImage       Kind = "gif-image"
	GZIPArchive    Kind = "gzip-archive"
	SevenZip       Kind = "7z-archive"
	RARArchive     Kind = "rar-archive"
	PlainText      Kind = "plain-text"
)

// Info describes the detected content type and how it was detected.
type Info struct {
	Kind       Kind   `json:"kind"`
	Label      string `json:"label"`
	Confidence string `json:"confidence"`
}

// Detect uses file signatures and, for text-based scripts, a conservative
// extension/content heuristic. It never opens the file with another program.
func Detect(name string, prefix []byte) Info {
	if hasPDFHeader(prefix) {
		return Info{Kind: PDFDocument, Label: "PDF document", Confidence: "signature"}
	}
	if len(prefix) >= 8 && bytes.Equal(prefix[:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}) {
		return Info{Kind: OLEDocument, Label: "OLE compound document", Confidence: "signature"}
	}
	if len(prefix) >= 4 && bytes.Equal(prefix[:4], []byte{0x50, 0x4b, 0x03, 0x04}) {
		return Info{Kind: ZIPArchive, Label: "ZIP archive", Confidence: "signature"}
	}
	if len(prefix) >= 4 && (bytes.Equal(prefix[:4], []byte{0x50, 0x4b, 0x05, 0x06}) || bytes.Equal(prefix[:4], []byte{0x50, 0x4b, 0x07, 0x08})) {
		return Info{Kind: ZIPArchive, Label: "ZIP archive", Confidence: "signature"}
	}
	if len(prefix) >= 6 && bytes.Equal(prefix[:6], []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}) {
		return Info{Kind: SevenZip, Label: "7z archive", Confidence: "signature"}
	}
	if len(prefix) >= 6 && bytes.Equal(prefix[:6], []byte("Rar!\x1a\x07")) {
		return Info{Kind: RARArchive, Label: "RAR archive", Confidence: "signature"}
	}
	if len(prefix) >= 2 && bytes.Equal(prefix[:2], []byte{0x1f, 0x8b}) {
		return Info{Kind: GZIPArchive, Label: "GZIP archive", Confidence: "signature"}
	}
	if len(prefix) >= 8 && bytes.Equal(prefix[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return Info{Kind: PNGImage, Label: "PNG image", Confidence: "signature"}
	}
	if len(prefix) >= 3 && bytes.Equal(prefix[:3], []byte{0xff, 0xd8, 0xff}) {
		return Info{Kind: JPEGImage, Label: "JPEG image", Confidence: "signature"}
	}
	if len(prefix) >= 6 && (bytes.Equal(prefix[:6], []byte("GIF87a")) || bytes.Equal(prefix[:6], []byte("GIF89a"))) {
		return Info{Kind: GIFImage, Label: "GIF image", Confidence: "signature"}
	}
	if len(prefix) >= 20 && bytes.Equal(prefix[:4], []byte{0x4c, 0, 0, 0}) && bytes.Equal(prefix[4:20], []byte{1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}) {
		return Info{Kind: Shortcut, Label: "Windows shortcut", Confidence: "signature"}
	}
	if len(prefix) >= 0x8006 && bytes.Equal(prefix[0x8001:0x8006], []byte("CD001")) {
		return Info{Kind: ISOImage, Label: "ISO disk image", Confidence: "signature"}
	}
	if len(prefix) >= 4 && bytes.Equal(prefix[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return Info{Kind: ELFProgram, Label: "ELF program", Confidence: "signature"}
	}
	if isMachO(prefix) {
		return Info{Kind: MachOProgram, Label: "Mach-O program", Confidence: "signature"}
	}
	if isPE(prefix) {
		return Info{Kind: WindowsProgram, Label: "Windows executable (PE)", Confidence: "PE signature"}
	}
	if isMZ(prefix) {
		return Info{Kind: Unknown, Label: "possible DOS/Windows program", Confidence: "MZ header only"}
	}
	if bytes.HasPrefix(prefix, []byte("#!")) {
		return Info{Kind: Script, Label: "script", Confidence: "interpreter line"}
	}
	if isText(prefix) {
		if label := textScriptLabel(name); label != "" {
			return Info{Kind: Script, Label: label, Confidence: "text content and extension"}
		}
		return Info{Kind: PlainText, Label: "plain text", Confidence: "text heuristic"}
	}
	return Info{Kind: Unknown, Label: "unrecognized file type", Confidence: "none"}
}

func isMZ(data []byte) bool {
	return len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
}

func isPE(data []byte) bool {
	if !isMZ(data) || len(data) < 0x40 {
		return false
	}
	offset := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	return offset >= 0x40 && offset+4 <= len(data) && bytes.Equal(data[offset:offset+4], []byte{'P', 'E', 0, 0})
}

func hasPDFHeader(data []byte) bool {
	limit := len(data)
	if limit > 1024 {
		limit = 1024
	}
	return bytes.Contains(data[:limit], []byte("%PDF-"))
}

func isMachO(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	sig := string(data[:4])
	switch sig {
	case "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xbe\xba\xfe\xca":
		return true
	default:
		return false
	}
}

func isText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	for _, b := range data {
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' && b != '\f' {
			return false
		}
	}
	return true
}

func textScriptLabel(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".bat", ".cmd":
		return "Windows command script (extension-indicated)"
	case ".ps1":
		return "PowerShell script (extension-indicated)"
	case ".vbs":
		return "VBScript (extension-indicated)"
	case ".js", ".jse":
		return "JavaScript file (extension-indicated)"
	case ".sh", ".bash":
		return "shell script (extension-indicated)"
	default:
		return ""
	}
}
