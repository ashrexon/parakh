package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ashrexon/parakh/internal/scan"
)

func TestRunJSONPrintsMachineReadableResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows worker isolation is intentionally unavailable until its sandbox is implemented")
	}
	workerBinary := filepath.Join(t.TempDir(), "parakh-worker")
	buildWorker := exec.Command("go", "build", "-o", workerBinary, "../worker")
	if output, err := buildWorker.CombinedOutput(); err != nil {
		t.Fatalf("build worker: %v\n%s", err, output)
	}
	previousWorkerPath := resolveWorkerPath
	resolveWorkerPath = func() string { return workerBinary }
	t.Cleanup(func() { resolveWorkerPath = previousWorkerPath })

	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, []byte("plain text"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"--json", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %q", code, stderr.String())
	}
	var result scan.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("JSON output did not parse: %v; output: %s", err, stdout.String())
	}
	if result.Verdict != scan.NoWarningSignsFound {
		t.Fatalf("verdict = %q, want %q", result.Verdict, scan.NoWarningSignsFound)
	}
}

func TestRunRequiresOneFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}
