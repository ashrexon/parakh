//go:build !windows
// +build !windows

package signature

func verifyFile(string) State {
	return Unavailable
}
