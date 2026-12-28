package worker

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/parakh/internal/scan"
)

func TestWorkerReadsOnlyThroughInheritedHandle(t *testing.T) {
	workerPath := buildWorker(t)
	root := t.TempDir()
	plainPath := filepath.Join(root, "notes.txt")
	if err := os.WriteFile(plainPath, []byte("A plain test note.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plainResult := CheckPath(plainPath, workerPath)
	if plainResult.Verdict != scan.NoWarningSignsFound || plainResult.SHA256 == "" {
		t.Fatalf("unexpected plain-file worker result: %#v", plainResult)
	}
	archivePath := filepath.Join(root, "received.zip")
	if err := os.WriteFile(archivePath, nestedArchiveFixture(t), 0o600); err != nil {
		t.Fatal(err)
	}
	archiveResult := CheckPath(archivePath, workerPath)
	if archiveResult.Verdict != scan.DontOpen {
		t.Fatalf("unexpected nested-archive worker result: %#v", archiveResult)
	}
	bombPath := filepath.Join(root, "oversized.zip")
	if err := os.WriteFile(bombPath, zipBombFixture(t), 0o600); err != nil {
		t.Fatal(err)
	}
	bombResult := CheckPath(bombPath, workerPath)
	if bombResult.Verdict != scan.CouldNotCheck {
		t.Fatalf("zip-bomb worker verdict = %q, want %q", bombResult.Verdict, scan.CouldNotCheck)
	}
}

func TestWorkerKernelDeniesNetworkAccess(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	if port == 0 {
		t.Fatal("test listener received an invalid port")
	}

	workerPath := buildWorker(t)
	inputPath := filepath.Join(t.TempDir(), "probe-input.txt")
	if err := os.WriteFile(inputPath, []byte("harmless test input"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, workerPath, "--test-network-denial")
	cleanup, err := prepareChild(command, input)
	if err != nil {
		t.Fatalf("prepare network probe worker: %v", err)
	}
	defer cleanup()
	stdinReader, stdinWriter := io.Pipe()
	command.Stdin = stdinReader
	defer stdinReader.Close()
	var output bytes.Buffer
	command.Stdout = &output
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatalf("start network probe worker: %v", err)
	}
	release, err := containWorker(command.Process)
	if err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("contain network probe worker: %v", err)
	}
	probe := []byte{'1', byte(port >> 8), byte(port)}
	_, writeErr := stdinWriter.Write(probe)
	_ = stdinWriter.Close()
	waitErr := command.Wait()
	release()
	if writeErr != nil || waitErr != nil {
		t.Fatalf("network-denial probe failed: write=%v wait=%v output=%q stderr=%q", writeErr, waitErr, output.String(), stderr.String())
	}
	if !strings.HasPrefix(strings.TrimSpace(output.String()), "network denied; worker ") {
		t.Fatalf("unexpected network probe output: %q", output.String())
	}
}

func TestKilledWorkerReturnsCouldNotCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("ordinary test input"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	name := "input.txt"
	result := checkOpenedFile(name, file, 50*time.Millisecond, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=TestWorkerSupervisorHelper", "--", "sleep")
	})
	if result.Verdict != scan.CouldNotCheck || !strings.Contains(result.Message, "time limit") {
		t.Fatalf("killed worker verdict = %q, want %q", result.Verdict, scan.CouldNotCheck)
	}
}

func TestWorkerCrashReturnsCouldNotCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("ordinary test input"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	result := checkOpenedFile("input.txt", file, 5*time.Second, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=TestWorkerSupervisorHelper", "--", "crash")
	})
	if result.Verdict != scan.CouldNotCheck || !strings.Contains(result.Message, "stopped before") {
		t.Fatalf("crashed worker result = %#v", result)
	}
}

func TestWorkerSupervisorHelper(t *testing.T) {
	mode := ""
	for i := 0; i+1 < len(os.Args); i++ {
		if os.Args[i] == "--" {
			mode = os.Args[i+1]
			break
		}
	}
	switch mode {
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "crash":
		os.Exit(17)
	case "spin":
		for {
			runtime.Gosched()
		}
	case "allocate":
		payload := make([]byte, 512<<20)
		for i := 0; i < len(payload); i += 4096 {
			payload[i] = 1
		}
		os.Exit(0)
	default:
		return
	}
}

func buildWorker(t *testing.T) string {
	t.Helper()
	if installed := os.Getenv("PARAKH_TEST_WORKER_PATH"); installed != "" {
		info, err := os.Stat(installed)
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("installed worker path is unavailable: %q", installed)
		}
		return installed
	}
	path := filepath.Join(t.TempDir(), "parakh-worker")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	command := exec.Command("go", "build", "-o", path, "../../cmd/worker")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build worker: %v\n%s", err, output)
	}
	return path
}

func nestedArchiveFixture(t *testing.T) []byte {
	t.Helper()
	var inner bytes.Buffer
	innerWriter := zip.NewWriter(&inner)
	member, err := innerWriter.Create("invoice.pdf.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write(harmlessPEFixture()); err != nil {
		t.Fatal(err)
	}
	if err := innerWriter.Close(); err != nil {
		t.Fatal(err)
	}
	var outer bytes.Buffer
	outerWriter := zip.NewWriter(&outer)
	member, err = outerWriter.Create("nested.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write(inner.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := outerWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return outer.Bytes()
}

func zipBombFixture(t *testing.T) []byte {
	t.Helper()
	var output bytes.Buffer
	w := zip.NewWriter(&output)
	entry, err := w.Create("payload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data := output.Bytes()
	patched := false
	for i := 0; i+30 <= len(data); i++ {
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 3, 4}) && i+26 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+22:i+26], uint32(200<<20)+1)
			patched = true
		}
		if bytes.Equal(data[i:i+4], []byte{'P', 'K', 1, 2}) && i+28 <= len(data) {
			binary.LittleEndian.PutUint32(data[i+24:i+28], uint32(200<<20)+1)
			patched = true
		}
	}
	if !patched {
		t.Fatal("test ZIP headers were not found")
	}
	return data
}

func harmlessPEFixture() []byte {
	data := make([]byte, 0x200)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[0x44:0x46], 0x8664)
	binary.LittleEndian.PutUint16(data[0x54:0x56], 0xf0)
	optional := 0x58
	binary.LittleEndian.PutUint16(data[optional:optional+2], 0x20b)
	binary.LittleEndian.PutUint32(data[optional+108:optional+112], 16)
	return data
}
