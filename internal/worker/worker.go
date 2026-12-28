package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/ashrexon/parakh/internal/scan"
)

const (
	DefaultTimeout = 60 * time.Second
	maxResponse    = 8 << 20
)

type request struct {
	Name string `json:"name"`
}

type response struct {
	Result scan.Result `json:"result"`
}

// CheckPath opens a read-only handle in the parent and delegates every file
// content read to the isolated worker process.
func CheckPath(path, workerPath string) scan.Result {
	file, closeFile, err := openInput(path)
	if err != nil {
		return failed(filepath.Base(path), "Parakh could not prepare this file for the worker.")
	}
	defer closeFile()

	return CheckOpenedFile(filepath.Base(path), file, workerPath, DefaultTimeout)
}

// CheckOpenedFile is split out so the process supervisor can be tested with a
// harmless helper process without involving any checked-file behavior.
func CheckOpenedFile(name string, file *os.File, workerPath string, timeout time.Duration) scan.Result {
	if workerPath == "" {
		return failed(name, "Parakh could not start its checking worker.")
	}
	return checkOpenedFile(name, file, timeout, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, workerPath)
	})
}

func checkOpenedFile(name string, file *os.File, timeout time.Duration, command func(context.Context) *exec.Cmd) scan.Result {
	if file == nil || command == nil || timeout <= 0 {
		return failed(name, "Parakh could not start its checking worker.")
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := command(ctx)
	cleanupChild, err := prepareChild(cmd, file)
	if err != nil {
		return failed(name, "Parakh could not isolate its checking worker.")
	}
	defer cleanupChild()

	requestBytes, err := json.Marshal(request{Name: filepath.Base(name)})
	if err != nil {
		return failed(name, "Parakh could not prepare the worker request.")
	}
	stdinReader, stdinWriter := io.Pipe()
	cmd.Stdin = stdinReader
	defer stdinReader.Close()
	var stdout cappedBuffer
	cmd.Stdout = &stdout
	var stderr cappedBuffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		stdinWriter.Close()
		return failed(name, "The checking worker could not be started.")
	}
	releaseContainment, containErr := containWorker(cmd.Process)
	if containErr != nil {
		_ = stdinWriter.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return failed(name, "Parakh could not apply the worker resource limits.")
	}
	_, writeErr := stdinWriter.Write(requestBytes)
	_ = stdinWriter.Close()
	waitErr := cmd.Wait()
	releaseContainment()
	if writeErr != nil || waitErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return failed(name, "The checking worker reached its time limit and was stopped.")
		}
		return failed(name, "The checking worker stopped before it could finish.")
	}
	if stdout.overflow {
		return failed(name, "The checking worker returned too much data.")
	}
	var reply response
	if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil || reply.Result.Verdict == "" || reply.Result.Message == "" {
		return failed(name, "The checking worker returned an incomplete result.")
	}
	return reply.Result
}

// Serve is the worker entry point. Platform sandbox setup must succeed before
// any bytes from the checked file are read.
func Serve(input io.Reader, output io.Writer) error {
	if err := installSandbox(); err != nil {
		return err
	}
	var req request
	decoder := json.NewDecoder(io.LimitReader(input, 4096))
	if err := decoder.Decode(&req); err != nil || filepath.Base(req.Name) != req.Name || req.Name == "." || req.Name == "" {
		return errors.New("invalid worker request")
	}
	file, err := workerInputFile()
	if err != nil {
		return err
	}
	defer file.Close()
	result := scan.AnalyzeOpened(req.Name, file)
	return json.NewEncoder(output).Encode(response{Result: result})
}

// CheckNetworkIsolation is an offline diagnostic used by the worker test.
// It targets a controlled loopback listener and succeeds only when the kernel
// denies access before a TCP connection can be established.
func CheckNetworkIsolation(targetPort uint16) error {
	if err := installSandbox(); err != nil {
		return err
	}
	return probeNetwork(targetPort)
}

// SandboxIdentity is a diagnostic value used only by the offline sandbox test.
func SandboxIdentity() string {
	return sandboxIdentity()
}

type cappedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxResponse {
		b.overflow = true
		return 0, errors.New("worker output limit exceeded")
	}
	return b.Buffer.Write(p)
}

func failed(name, detail string) scan.Result {
	return scan.Result{
		FileName: name,
		Verdict:  scan.CouldNotCheck,
		Message:  "Couldn't check this file. " + detail,
		Reasons:  []scan.Reason{{Code: "worker-failed", Message: detail}},
	}
}
