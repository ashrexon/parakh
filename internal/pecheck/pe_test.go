package pecheck

import (
	"encoding/binary"
	"testing"
)

func TestParsePE32PlusAndDetectCertificateTable(t *testing.T) {
	data := makePEFixture()
	header, err := Parse(data, uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !header.PE32Plus || header.HasCertificateTable {
		t.Fatalf("unexpected unsigned PE header: %#v", header)
	}

	securityDirectory := 0x58 + 112 + 4*8
	binary.LittleEndian.PutUint32(data[securityDirectory:securityDirectory+4], 0x180)
	binary.LittleEndian.PutUint32(data[securityDirectory+4:securityDirectory+8], 8)
	header, err = Parse(data, uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !header.HasCertificateTable || header.CertificateOffset != 0x180 || header.CertificateSize != 8 {
		t.Fatalf("certificate table not detected: %#v", header)
	}
}

func TestParseRejectsInvalidCertificateRange(t *testing.T) {
	data := makePEFixture()
	securityDirectory := 0x58 + 112 + 4*8
	binary.LittleEndian.PutUint32(data[securityDirectory:securityDirectory+4], 0x1f0)
	binary.LittleEndian.PutUint32(data[securityDirectory+4:securityDirectory+8], 0x40)
	if _, err := Parse(data, uint64(len(data))); err == nil {
		t.Fatal("expected out-of-range certificate table to fail")
	}
}

func makePEFixture() []byte {
	data := make([]byte, 0x200)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(data[0x54:0x56], 0xf0)
	optional := 0x58
	binary.LittleEndian.PutUint16(data[optional:optional+2], 0x20b)
	binary.LittleEndian.PutUint32(data[optional+108:optional+112], 16)
	return data
}

func FuzzParse(f *testing.F) {
	f.Add(makePEFixture())
	f.Add([]byte("not a program"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = Parse(data, uint64(len(data)))
	})
}
