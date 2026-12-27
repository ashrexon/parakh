//go:build windows

package worker

import (
	"errors"
	"os"
	"os/exec"
)

var errWindowsSandboxUnavailable = errors.New("Windows AppContainer and network isolation are not implemented")

func openInput(string) (*os.File, func(), error) {
	return nil, nil, errWindowsSandboxUnavailable
}

func prepareChild(*exec.Cmd, *os.File) error {
	return errWindowsSandboxUnavailable
}

func workerInputFile() (*os.File, error) {
	return nil, errWindowsSandboxUnavailable
}

func installSandbox() error {
	return errWindowsSandboxUnavailable
}

func probeNetwork() error {
	return errWindowsSandboxUnavailable
}

func sandboxIdentity() string {
	return "unavailable"
}
