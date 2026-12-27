package filetype

import (
	"encoding/binary"
	"testing"
)

func TestDetectRecognizesContentSignatures(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want Kind
	}{
		{"pdf", []byte("%PDF-1.7\n"), PDFDocument},
		{"zip", []byte{'P', 'K', 3, 4, 0}, ZIPArchive},
		{"png", []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, PNGImage},
		{"elf", []byte{0x7f, 'E', 'L', 'F', 2, 1}, ELFProgram},
		{"ole", []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}, OLEDocument},
		{"rar", []byte("Rar!\x1a\x07\x00"), RARArchive},
		{"shortcut", []byte{0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}, Shortcut},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Detect("file.bin", tt.data).Kind; got != tt.want {
				t.Fatalf("Detect() kind = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDetectRequiresPEHeaderForWindowsProgram(t *testing.T) {
	data := make([]byte, 0x80)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	if got := Detect("invoice.pdf.exe", data); got.Kind != WindowsProgram {
		t.Fatalf("valid PE kind = %q, want %q", got.Kind, WindowsProgram)
	}

	copy(data[0x40:0x44], []byte("NOPE"))
	if got := Detect("invoice.pdf.exe", data); got.Kind != Unknown {
		t.Fatalf("MZ without PE signature kind = %q, want %q", got.Kind, Unknown)
	}
}

func TestDetectISOAtStandardDescriptorOffset(t *testing.T) {
	data := make([]byte, 0x8006)
	copy(data[0x8001:0x8006], "CD001")
	if got := Detect("disc.bin", data).Kind; got != ISOImage {
		t.Fatalf("Detect() kind = %q, want %q", got, ISOImage)
	}
}

func TestDetectTextScriptUsesExtensionAndTextContent(t *testing.T) {
	got := Detect("check.ps1", []byte("Write-Output 'hello'\n"))
	if got.Kind != Script || got.Confidence != "text content and extension" {
		t.Fatalf("Detect() = %#v, want extension-indicated script", got)
	}
	if got := Detect("check.ps1", []byte{0, 1, 2, 3}); got.Kind != Unknown {
		t.Fatalf("binary .ps1 kind = %q, want %q", got.Kind, Unknown)
	}
}

func FuzzDetect(f *testing.F) {
	f.Add([]byte("%PDF-1.7"))
	f.Add([]byte{'P', 'K', 3, 4})
	f.Add([]byte("plain sample text"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_ = Detect("sample.bin", data)
	})
}
