//go:build !windows

package startup

import "errors"

func Supported() bool { return false }

func Enabled() (bool, error) { return false, nil }

func SetEnabled(enabled bool) error {
	if enabled {
		return errors.New("start at sign-in is only available on Windows")
	}
	return nil
}
