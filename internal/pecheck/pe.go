package pecheck

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrInvalidPE = errors.New("invalid PE header")

type Header struct {
	Machine             uint16
	PE32Plus            bool
	HasCertificateTable bool
	CertificateOffset   uint32
	CertificateSize     uint32
}

// Parse reads only PE headers; it never maps or executes the image.
func Parse(data []byte, fileSize uint64) (Header, error) {
	var header Header
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return header, ErrInvalidPE
	}
	peOffset := uint64(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOffset < 0x40 || peOffset+24 > uint64(len(data)) || string(data[peOffset:peOffset+4]) != "PE\x00\x00" {
		return header, ErrInvalidPE
	}
	coff := peOffset + 4
	header.Machine = binary.LittleEndian.Uint16(data[coff : coff+2])
	optionalSize := uint64(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	optional := coff + 20
	if optionalSize < 2 || optional+optionalSize > uint64(len(data)) {
		return Header{}, fmt.Errorf("%w: truncated optional header", ErrInvalidPE)
	}

	magic := binary.LittleEndian.Uint16(data[optional : optional+2])
	var numberOffset, directoriesOffset uint64
	switch magic {
	case 0x10b:
		numberOffset, directoriesOffset = 92, 96
	case 0x20b:
		header.PE32Plus = true
		numberOffset, directoriesOffset = 108, 112
	default:
		return Header{}, fmt.Errorf("%w: unsupported optional header", ErrInvalidPE)
	}
	if optionalSize < numberOffset+4 {
		return Header{}, fmt.Errorf("%w: missing data-directory count", ErrInvalidPE)
	}
	numberOfDirectories := binary.LittleEndian.Uint32(data[optional+numberOffset : optional+numberOffset+4])
	if numberOfDirectories <= 4 {
		return header, nil
	}
	certificateDirectory := optional + directoriesOffset + 4*8
	if optionalSize < directoriesOffset+5*8 || certificateDirectory+8 > optional+optionalSize {
		return Header{}, fmt.Errorf("%w: truncated security directory", ErrInvalidPE)
	}
	header.CertificateOffset = binary.LittleEndian.Uint32(data[certificateDirectory : certificateDirectory+4])
	header.CertificateSize = binary.LittleEndian.Uint32(data[certificateDirectory+4 : certificateDirectory+8])
	if (header.CertificateOffset == 0) != (header.CertificateSize == 0) {
		return Header{}, fmt.Errorf("%w: incomplete security directory", ErrInvalidPE)
	}
	if header.CertificateSize > 0 {
		if uint64(header.CertificateOffset) > fileSize || uint64(header.CertificateSize) > fileSize-uint64(header.CertificateOffset) {
			return Header{}, fmt.Errorf("%w: certificate table exceeds file", ErrInvalidPE)
		}
		header.HasCertificateTable = true
	}
	return header, nil
}
