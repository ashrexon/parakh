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

	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
	}
	var path string
	var checked []string
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		state := signature.CheckFile(candidate)
		checked = append(checked, filepath.Base(candidate)+"="+string(state))
		if state == signature.Trusted {
			path = candidate
			break
		}
	}
	if path == "" {
		t.Fatalf("Windows runner had no trusted embedded-signed program among candidates: %v", checked)
	}
	result := Analyze(path)
	if result.Signature != signature.Trusted {
		t.Fatalf("runner program signature = %q, want trusted; result=%#v", result.Signature, result)
	}
	if result.Verdict == DontOpen {
		t.Fatalf("trusted runner program received the strongest warning: %#v", result)
	}
}
