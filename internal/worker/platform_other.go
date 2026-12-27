//go:build !linux && !windows

package worker

import (
	"errors"
	"os"
	"os/exec"
)

var errSandboxUnavailable = errors.New("worker sandbox is unavailable on this operating system")

func openInput(string) (*os.File, func(), error) {
	return nil, nil, errSandboxUnavailable
}

func prepareChild(*exec.Cmd, *os.File) error {
	return errSandboxUnavailable
}

func workerInputFile() (*os.File, error) {
	return nil, errSandboxUnavailable
}

func installSandbox() error {
	return errSandboxUnavailable
}

func probeNetwork() error {
	return errSandboxUnavailable
}

func sandboxIdentity() string {
	return "unavailable"
}
