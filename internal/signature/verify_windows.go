//go:build windows
// +build windows

package signature

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	wtdUIChoiceNone                 = 2
	wtdChoiceFile                   = 1
	wtdStateActionVerify            = 1
	wtdStateActionClose             = 2
	wtdCacheOnlyURLRetrieval        = 0x1000
	wtdRevocationCheckNone          = 0
	trustENoSignature        uint32 = 0x800B0100
)

type winTrustGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type winTrustFileInfo struct {
	Size       uint32
	FilePath   *uint16
	FileHandle syscall.Handle
	Subject    *winTrustGUID
}

type winTrustData struct {
	Size               uint32
	PolicyCallbackData uintptr
	SIPClientData      uintptr
	UIChoice           uint32
	RevocationChecks   uint32
	UnionChoice        uint32
	FileInfo           uintptr
	StateAction        uint32
	StateData          syscall.Handle
	URLReference       *uint16
	ProviderFlags      uint32
	UIContext          uint32
	SignatureSettings  uintptr
}

func verifyOpenedFile(file *os.File) State {
	if file == nil || file.Fd() == ^uintptr(0) {
		return Unavailable
	}
	fileInfo := winTrustFileInfo{Size: uint32(unsafe.Sizeof(winTrustFileInfo{})), FileHandle: syscall.Handle(file.Fd())}
	data := winTrustData{
		Size:             uint32(unsafe.Sizeof(winTrustData{})),
		UIChoice:         wtdUIChoiceNone,
		RevocationChecks: wtdRevocationCheckNone,
		UnionChoice:      wtdChoiceFile,
		FileInfo:         uintptr(unsafe.Pointer(&fileInfo)),
		StateAction:      wtdStateActionVerify,
		ProviderFlags:    wtdCacheOnlyURLRetrieval,
	}
	action := winTrustGUID{Data1: 0x00AAC56B, Data2: 0xCD44, Data3: 0x11D0, Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}
	proc, err := systemTrustProcedure()
	if err != nil {
		return Unavailable
	}
	if err := proc.Find(); err != nil {
		return Unavailable
	}
	result, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
	state := Invalid
	if uint32(result) == 0 {
		state = Trusted
	} else if uint32(result) == trustENoSignature {
		state = Unsigned
	}
	data.StateAction = wtdStateActionClose
	_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
	return state
}

func systemTrustProcedure() (*syscall.LazyProc, error) {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getSystemDirectory := kernel32.NewProc("GetSystemDirectoryW")
	buffer := make([]uint16, 32768)
	length, _, _ := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	runtime.KeepAlive(buffer)
	if length == 0 || length >= uintptr(len(buffer)) {
		return nil, syscall.EINVAL
	}
	directory := syscall.UTF16ToString(buffer[:length])
	path := filepath.Join(directory, "wintrust.dll")
	return syscall.NewLazyDLL(path).NewProc("WinVerifyTrust"), nil
}
