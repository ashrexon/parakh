package signature

import (
	"encoding/binary"
	"testing"
)

func TestStateFromPEPrefixDistinguishesUnsignedAndPresent(t *testing.T) {
	data := makePEBytes()
	if got := StateFromPEPrefix(data, uint64(len(data))); got != Unsigned {
		t.Fatalf("unsigned state = %q, want %q", got, Unsigned)
	}
	securityDirectory := 0x58 + 112 + 4*8
	binary.LittleEndian.PutUint32(data[securityDirectory:securityDirectory+4], 0x180)
	binary.LittleEndian.PutUint32(data[securityDirectory+4:securityDirectory+8], 8)
	if got := StateFromPEPrefix(data, uint64(len(data))); got != PresentButNotVerified {
		t.Fatalf("signed-present state = %q, want %q", got, PresentButNotVerified)
	}
}

func makePEBytes() []byte {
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
