//go:build windows

package signature

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckOpenedFileClassifiesUnsignedAndInvalidPrograms(t *testing.T) {
	tests := []struct {
		name  string
		state State
	}{
		{name: "unsigned", state: Unsigned},
		{name: "invalid certificate table", state: Invalid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := signaturePEFixture(test.name == "invalid certificate table")
			path := filepath.Join(t.TempDir(), "harmless-program.exe")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if got := CheckOpenedFile(file); got != test.state {
				t.Fatalf("signature state = %q, want %q", got, test.state)
			}
		})
	}
}

func TestCheckFileMissingPathIsUnavailable(t *testing.T) {
	if got := CheckFile(filepath.Join(t.TempDir(), "missing.exe")); got != Unavailable {
		t.Fatalf("missing-file signature state = %q, want %q", got, Unavailable)
	}
}

func signaturePEFixture(withCertificate bool) []byte {
	data := make([]byte, 0x208)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(data[0x54:0x56], 0xf0)
	optional := 0x58
	binary.LittleEndian.PutUint16(data[optional:optional+2], 0x20b)
	binary.LittleEndian.PutUint32(data[optional+108:optional+112], 16)
	if withCertificate {
		securityDirectory := optional + 112 + 4*8
		binary.LittleEndian.PutUint32(data[securityDirectory:securityDirectory+4], 0x200)
		binary.LittleEndian.PutUint32(data[securityDirectory+4:securityDirectory+8], 8)
		copy(data[0x200:], []byte("NOTSIGN!"))
	}
	return data
}
