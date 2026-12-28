//go:build windows

package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ashrexon/parakh/internal/signature"
)

func TestWindowsRunnerTrustedProgramIsNotDontOpen(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Fatal("Windows runner did not provide SystemRoot")
	}
	path := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("runner's signed PowerShell program is unavailable: %v", err)
	}
	result := Analyze(path)
	if result.Signature != signature.Trusted {
		t.Fatalf("runner program signature = %q, want trusted; result=%#v", result.Signature, result)
	}
	if result.Verdict == DontOpen {
		t.Fatalf("trusted runner program received the strongest warning: %#v", result)
	}
}
