//go:build !windows
// +build !windows

package signature

import "os"

func verifyOpenedFile(*os.File) State {
	return Unavailable
}
