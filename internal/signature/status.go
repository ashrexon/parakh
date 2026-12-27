package signature

import (
	"errors"
	"io"
	"os"

	"github.com/ashrexon/parakh/internal/pecheck"
)

type State string

const (
	Unsigned              State = "unsigned"
	Trusted               State = "trusted"
	Invalid               State = "invalid"
	Unavailable           State = "unavailable"
	PresentButNotVerified State = "present_but_not_verified"
)

// CheckFile verifies a PE file using the platform trust provider. It does not
// execute the target. The Windows provider is configured not to fetch trust
// material from the network.
func CheckFile(path string) State {
	f, err := os.Open(path)
	if err != nil {
		return Unavailable
	}
	defer f.Close()
	return CheckOpenedFile(f)
}

// CheckOpenedFile reads a small PE header prefix from an existing handle and
// asks the platform trust provider to validate that same handle if signed.
func CheckOpenedFile(f *os.File) State {
	if f == nil {
		return Unavailable
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 {
		return Unavailable
	}
	prefix := make([]byte, 0x8006)
	n, readErr := f.ReadAt(prefix, 0)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return Unavailable
	}
	header, err := pecheck.Parse(prefix[:n], uint64(info.Size()))
	if err != nil {
		return Invalid
	}
	if !header.HasCertificateTable {
		return Unsigned
	}
	return verifyOpenedFile(f)
}

// StateFromPEPrefix classifies certificate presence without claiming that a
// present signature is trusted. It is used for archive members that are never
// written to disk.
func StateFromPEPrefix(prefix []byte, fileSize uint64) State {
	header, err := pecheck.Parse(prefix, fileSize)
	if err != nil {
		return Invalid
	}
	if !header.HasCertificateTable {
		return Unsigned
	}
	return PresentButNotVerified
}
