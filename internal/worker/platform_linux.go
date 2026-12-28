//go:build linux

package worker

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs  = 38
	seccompSetFilter = 1
	seccompTsync     = 1
	bpfLoadWordAbs   = 0x20
	bpfJumpEqual     = 0x15
	bpfReturn        = 0x06
	seccompAllow     = 0x7fff0000
	seccompErrno     = 0x00050000
)

func openInput(path string) (*os.File, func(), error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, errors.New("input is not a regular file")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		file.Close()
		return nil, nil, errors.New("opened input is not a regular file")
	}
	return file, func() { _ = file.Close() }, nil
}

func prepareChild(cmd *exec.Cmd, file *os.File) (func(), error) {
	cmd.ExtraFiles = []*os.File{file}
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	cmd.Env = append(cmd.Env, "PARAKH_INPUT_FD=3")
	return func() {}, nil
}

func containWorker(*os.Process) (func(), error) {
	return func() {}, nil
}

func workerInputFile() (*os.File, error) {
	file := os.NewFile(3, "checked-input")
	if file == nil {
		return nil, errors.New("worker input handle missing")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("worker input is not a regular file")
	}
	return file, nil
}

func installSandbox() error {
	memory := &syscall.Rlimit{Cur: 2 << 30, Max: 2 << 30}
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, memory); err != nil {
		return fmt.Errorf("set worker address-space limit: %w", err)
	}
	cpu := &syscall.Rlimit{Cur: 60, Max: 61}
	if err := syscall.Setrlimit(syscall.RLIMIT_CPU, cpu); err != nil {
		return fmt.Errorf("set worker CPU limit: %w", err)
	}
	files := &syscall.Rlimit{Cur: 32, Max: 32}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, files); err != nil {
		return fmt.Errorf("set worker file limit: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := syscall.Setgroups([]int{}); err != nil {
			return fmt.Errorf("drop worker supplementary groups: %w", err)
		}
		if err := syscall.Setgid(65534); err != nil {
			return fmt.Errorf("drop worker group identity: %w", err)
		}
		if err := syscall.Setuid(65534); err != nil {
			return fmt.Errorf("drop worker user identity: %w", err)
		}
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("set worker no-new-privileges: %w", errno)
	}
	filters := networkDenyFilter()
	program := syscall.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	seccompNumber, err := seccompSyscallNumber()
	if err != nil {
		return err
	}
	result, _, errno := syscall.Syscall6(seccompNumber, seccompSetFilter, seccompTsync, uintptr(unsafe.Pointer(&program)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("install worker network filter: %w", errno)
	}
	if result != 0 {
		return fmt.Errorf("install worker network filter: sync failed on thread %d", result)
	}
	return nil
}

func seccompSyscallNumber() (uintptr, error) {
	switch runtime.GOARCH {
	case "amd64":
		return 317, nil
	case "arm64":
		return 277, nil
	default:
		return 0, fmt.Errorf("seccomp is not configured for Linux %s", runtime.GOARCH)
	}
}

func networkDenyFilter() []syscall.SockFilter {
	blocked := []uint32{
		uint32(syscall.SYS_SOCKET), uint32(syscall.SYS_SOCKETPAIR),
		uint32(syscall.SYS_CONNECT), uint32(syscall.SYS_ACCEPT),
		uint32(syscall.SYS_BIND), uint32(syscall.SYS_LISTEN),
		uint32(syscall.SYS_SENDTO), uint32(syscall.SYS_RECVFROM),
		uint32(syscall.SYS_SENDMSG), uint32(syscall.SYS_RECVMSG),
		425, // io_uring_setup can submit socket operations without socket().
	}
	if syscall.SYS_ACCEPT4 != 0 {
		blocked = append(blocked, uint32(syscall.SYS_ACCEPT4))
	}
	switch runtime.GOARCH {
	case "amd64":
		blocked = append(blocked, 2, 257, 437, 59, 322) // open, openat, openat2, execve, execveat
	case "arm64":
		blocked = append(blocked, 56, 437, 221, 281) // openat, openat2, execve, execveat
	}
	filter := []syscall.SockFilter{{Code: bpfLoadWordAbs, K: 0}}
	for _, number := range blocked {
		filter = append(filter,
			syscall.SockFilter{Code: bpfJumpEqual, Jf: 1, K: number},
			syscall.SockFilter{Code: bpfReturn, K: seccompErrno | uint32(syscall.EPERM)},
		)
	}
	return append(filter, syscall.SockFilter{Code: bpfReturn, K: seccompAllow})
}

func probeNetwork(_ uint16) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err == nil {
		_ = syscall.Close(fd)
		return errors.New("network socket was allowed")
	}
	if err != syscall.EPERM {
		return err
	}
	return nil
}

func sandboxIdentity() string {
	return strconv.Itoa(os.Geteuid())
}
