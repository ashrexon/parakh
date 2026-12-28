//go:build windows

package worker

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	fileFlagOpenReparsePoint = 0x00200000
	fileFlagSequentialScan   = 0x08000000
	fileAttributeDirectory   = 0x10
	fileAttributeReparse     = 0x400
	procTokenIsAppContainer  = 29
	procTokenCapabilities    = 30
	jobObjectExtendedLimits  = 9
	jobLimitProcessTime      = 0x2
	jobLimitProcessMemory    = 0x100
	jobLimitKillOnClose      = 0x2000
	processSetQuota          = 0x0100
	processTerminate         = 0x0001
	errorAlreadyExistsHR     = 0x800700B7
	wsaAccessDenied          = 10013
	wsaNetworkUnreachable    = 10051
	wsaHostUnreachable       = 10065
)

type securityCapabilities struct {
	AppContainerSID uintptr
	Capabilities    uintptr
	CapabilityCount uint32
	Reserved        uint32
}

type jobBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobExtendedLimitInformation struct {
	BasicLimitInformation jobBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func openInput(path string) (*os.File, func(), error) {
	path16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	handle, err := syscall.CreateFile(
		path16,
		0x80000000,
		1|2|4,
		nil,
		3,
		fileFlagOpenReparsePoint|fileFlagSequentialScan,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	info := new(syscall.ByHandleFileInformation)
	if err := syscall.GetFileInformationByHandle(handle, info); err != nil {
		_ = syscall.CloseHandle(handle)
		return nil, nil, err
	}
	if info.FileAttributes&(fileAttributeDirectory|fileAttributeReparse) != 0 {
		_ = syscall.CloseHandle(handle)
		return nil, nil, errors.New("input is a directory or reparse point")
	}
	file := os.NewFile(uintptr(handle), path)
	return file, func() { _ = file.Close() }, nil
}

func prepareChild(cmd *exec.Cmd, file *os.File) (func(), error) {
	if file == nil {
		return nil, errors.New("input handle missing")
	}
	currentProcess, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var inherited syscall.Handle
	if err := syscall.DuplicateHandle(currentProcess, syscall.Handle(file.Fd()), currentProcess, &inherited, 0, true, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	token, err := newWorkerAppContainerToken()
	if err != nil {
		_ = syscall.CloseHandle(inherited)
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Token:                      token,
		AdditionalInheritedHandles: []syscall.Handle{inherited},
	}
	systemRoot := os.Getenv("SystemRoot")
	cmd.Env = []string{"SystemRoot=" + systemRoot, "PARAKH_INPUT_HANDLE=" + strconv.FormatUint(uint64(inherited), 10)}
	return func() {
		_ = syscall.CloseHandle(inherited)
		_ = syscall.CloseHandle(syscall.Handle(token))
	}, nil
}

func newWorkerAppContainerToken() (syscall.Token, error) {
	profileName, err := syscall.UTF16PtrFromString("AshrexonParakhWorker")
	if err != nil {
		return 0, err
	}
	displayName, _ := syscall.UTF16PtrFromString("Parakh File Check Worker")
	description, _ := syscall.UTF16PtrFromString("Restricted local file inspection worker")
	profileProc, err := systemProcedure("userenv.dll", "CreateAppContainerProfile")
	if err != nil {
		return 0, fmt.Errorf("find CreateAppContainerProfile: %w", err)
	}
	var appContainerSID uintptr
	hr, _, _ := profileProc.Call(
		uintptr(unsafe.Pointer(profileName)),
		uintptr(unsafe.Pointer(displayName)),
		uintptr(unsafe.Pointer(description)),
		0,
		0,
		uintptr(unsafe.Pointer(&appContainerSID)),
	)
	if uint32(hr) == errorAlreadyExistsHR {
		deriveProc, findErr := systemProcedure("userenv.dll", "DeriveAppContainerSidFromAppContainerName")
		if findErr != nil {
			return 0, fmt.Errorf("find DeriveAppContainerSidFromAppContainerName: %w", findErr)
		}
		hr, _, _ = deriveProc.Call(uintptr(unsafe.Pointer(profileName)), uintptr(unsafe.Pointer(&appContainerSID)))
	}
	if int32(hr) < 0 || appContainerSID == 0 {
		return 0, fmt.Errorf("create or derive worker AppContainer SID: HRESULT 0x%08X", uint32(hr))
	}
	defer syscall.LocalFree(syscall.Handle(appContainerSID))

	currentProcess, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, fmt.Errorf("get current process for AppContainer token: %w", err)
	}
	var baseToken syscall.Token
	if err := syscall.OpenProcessToken(currentProcess, syscall.TOKEN_QUERY|syscall.TOKEN_DUPLICATE, &baseToken); err != nil {
		return 0, fmt.Errorf("open source token for AppContainer: %w", err)
	}
	defer syscall.CloseHandle(syscall.Handle(baseToken))

	caps := securityCapabilities{AppContainerSID: appContainerSID}
	createTokenProc, err := systemProcedure("kernelbase.dll", "CreateAppContainerToken")
	if err != nil {
		return 0, fmt.Errorf("find CreateAppContainerToken: %w", err)
	}
	var workerToken syscall.Handle
	created, _, callErr := createTokenProc.Call(
		uintptr(baseToken),
		uintptr(unsafe.Pointer(&caps)),
		uintptr(unsafe.Pointer(&workerToken)),
	)
	if created == 0 {
		return 0, fmt.Errorf("CreateAppContainerToken: %w", callErr)
	}
	var queryToken syscall.Handle
	if err := syscall.DuplicateHandle(currentProcess, workerToken, currentProcess, &queryToken, syscall.TOKEN_QUERY, false, 0); err != nil {
		_ = syscall.CloseHandle(workerToken)
		return 0, fmt.Errorf("duplicate AppContainer token for verification: %w", err)
	}
	defer syscall.CloseHandle(queryToken)
	if err := verifyAppContainerToken(syscall.Token(queryToken)); err != nil {
		_ = syscall.CloseHandle(workerToken)
		return 0, fmt.Errorf("verify new AppContainer token: %w", err)
	}
	return syscall.Token(workerToken), nil
}

func containWorker(process *os.Process) (func(), error) {
	return containWorkerWithLimits(process, uintptr(2<<30), 60*10_000_000)
}

func containWorkerWithLimits(process *os.Process, memoryLimit uintptr, userTimeLimit int64) (func(), error) {
	if process == nil {
		return nil, errors.New("worker process missing")
	}
	if memoryLimit == 0 || userTimeLimit <= 0 {
		return nil, errors.New("worker resource limits must be positive")
	}
	createJob, err := systemProcedure("kernel32.dll", "CreateJobObjectW")
	if err != nil {
		return nil, err
	}
	job, _, callErr := createJob.Call(0, 0)
	if job == 0 {
		return nil, callErr
	}
	closeJob := func() { _ = syscall.CloseHandle(syscall.Handle(job)) }
	limits := jobExtendedLimitInformation{
		BasicLimitInformation: jobBasicLimitInformation{
			PerProcessUserTimeLimit: userTimeLimit,
			LimitFlags:              jobLimitProcessTime | jobLimitProcessMemory | jobLimitKillOnClose,
		},
		ProcessMemoryLimit: memoryLimit,
	}
	setLimits, err := systemProcedure("kernel32.dll", "SetInformationJobObject")
	if err != nil {
		closeJob()
		return nil, err
	}
	setResult, _, setErr := setLimits.Call(job, jobObjectExtendedLimits, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits))
	if setResult == 0 {
		closeJob()
		return nil, setErr
	}
	assign, err := systemProcedure("kernel32.dll", "AssignProcessToJobObject")
	if err != nil {
		closeJob()
		return nil, err
	}
	processHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(process.Pid))
	if err != nil {
		closeJob()
		return nil, err
	}
	defer syscall.CloseHandle(processHandle)
	assignResult, _, assignErr := assign.Call(job, uintptr(processHandle))
	if assignResult == 0 {
		closeJob()
		return nil, assignErr
	}
	return closeJob, nil
}

func workerInputFile() (*os.File, error) {
	value := os.Getenv("PARAKH_INPUT_HANDLE")
	handle, err := strconv.ParseUint(value, 10, 64)
	if err != nil || handle == 0 {
		return nil, errors.New("worker input handle is invalid")
	}
	file := os.NewFile(uintptr(handle), "checked-input")
	if file == nil {
		return nil, errors.New("worker input handle is unavailable")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("worker input is not a regular file")
	}
	return file, nil
}

func installSandbox() error {
	currentProcess, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(currentProcess, syscall.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer syscall.CloseHandle(syscall.Handle(token))
	return verifyAppContainerToken(token)
}

func verifyAppContainerToken(token syscall.Token) error {
	var appContainer uint32
	if err := syscall.GetTokenInformation(token, procTokenIsAppContainer, (*byte)(unsafe.Pointer(&appContainer)), uint32(unsafe.Sizeof(appContainer)), nil); err != nil {
		return fmt.Errorf("query TokenIsAppContainer: %w", err)
	}
	if appContainer != 1 {
		return errors.New("worker is not running in an AppContainer")
	}
	capabilities, err := tokenCapabilityCount(token)
	if err != nil {
		return fmt.Errorf("query TokenCapabilities: %w", err)
	}
	if capabilities != 0 {
		return errors.New("worker AppContainer unexpectedly has capabilities")
	}
	return nil
}

func tokenCapabilityCount(token syscall.Token) (uint32, error) {
	buffer := make([]byte, 64<<10)
	var needed uint32
	if err := syscall.GetTokenInformation(token, procTokenCapabilities, &buffer[0], uint32(len(buffer)), &needed); err != nil {
		// Retry with the exact size when the token has an unusually long
		// capability list. A zero-capability token still returns a count.
		if needed < 4 || needed > 1<<20 {
			return 0, err
		}
		buffer = make([]byte, needed)
		if err := syscall.GetTokenInformation(token, procTokenCapabilities, &buffer[0], needed, &needed); err != nil {
			return 0, err
		}
	}
	return *(*uint32)(unsafe.Pointer(&buffer[0])), nil
}

func probeNetwork() error {
	var data syscall.WSAData
	if err := syscall.WSAStartup(0x0202, &data); err != nil {
		return err
	}
	defer syscall.WSACleanup()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		if isNetworkDenied(err) {
			return nil
		}
		return fmt.Errorf("socket probe failed without a denial result: %w", err)
	}
	defer syscall.Closesocket(fd)
	err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
	if isNetworkDenied(err) {
		return nil
	}
	if err == nil {
		return errors.New("AppContainer connected to loopback")
	}
	return fmt.Errorf("loopback probe was not explicitly denied: %w", err)
}

func isNetworkDenied(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == wsaAccessDenied || errno == wsaNetworkUnreachable || errno == wsaHostUnreachable
}

func sandboxIdentity() string {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return "unavailable"
	}
	var token syscall.Token
	if syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token) != nil {
		return "unavailable"
	}
	defer syscall.CloseHandle(syscall.Handle(token))
	var inContainer uint32
	if syscall.GetTokenInformation(token, procTokenIsAppContainer, (*byte)(unsafe.Pointer(&inContainer)), uint32(unsafe.Sizeof(inContainer)), nil) != nil || inContainer != 1 {
		return "not-appcontainer"
	}
	return "appcontainer-without-capabilities"
}

func systemProcedure(library, name string) (*syscall.LazyProc, error) {
	directory, err := windowsSystemDirectory()
	if err != nil {
		return nil, err
	}
	proc := syscall.NewLazyDLL(filepath.Join(directory, library)).NewProc(name)
	if err := proc.Find(); err != nil {
		return nil, err
	}
	return proc, nil
}

func windowsSystemDirectory() (string, error) {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getSystemDirectory := kernel32.NewProc("GetSystemDirectoryW")
	buffer := make([]uint16, 32768)
	length, _, callErr := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if length == 0 || length >= uintptr(len(buffer)) {
		return "", callErr
	}
	return syscall.UTF16ToString(buffer[:length]), nil
}
