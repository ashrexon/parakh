package scan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/ashrexon/parakh/internal/filetype"
)

func TestAnalyzeDisguisedPEReturnsDontOpenAndHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invoice.pdf.exe")
	data := harmlessPE()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; result: %#v", result.Verdict, DontOpen, result)
	}
	if result.Detected.Kind != filetype.WindowsProgram {
		t.Fatalf("detected type = %q, want %q", result.Detected.Kind, filetype.WindowsProgram)
	}
	wantHash := sha256.Sum256(data)
	if result.SHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("sha256 = %q, want %q", result.SHA256, hex.EncodeToString(wantHash[:]))
	}
}

func TestAnalyzeProgramRenamedAsPDFReturnsDontOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invoice.pdf")
	if err := os.WriteFile(path, harmlessPE(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Analyze(path).Verdict; got != DontOpen {
		t.Fatalf("verdict = %q, want %q for a PE named as a PDF", got, DontOpen)
	}
}

func TestAnalyzePDFDoesNotReturnCleanBeforeActiveContentStage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.pdf")
	if err := os.WriteFile(path, []byte("%PDF-1.7\nsmall harmless fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Analyze(path).Verdict; got != CouldNotCheck {
		t.Fatalf("verdict = %q, want %q before PDF checks exist", got, CouldNotCheck)
	}
}

func TestAnalyzeFindsDisguisedProgramInsideNestedZIP(t *testing.T) {
	inner := zipBytes(t, "invoice.pdf.exe", harmlessPE())
	outer := zipBytes(t, "inside.zip", inner)
	path := filepath.Join(t.TempDir(), "download.zip")
	if err := os.WriteFile(path, outer, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != DontOpen {
		t.Fatalf("verdict = %q, want %q; message: %s", result.Verdict, DontOpen, result.Message)
	}
	if result.ArchiveEntries != 2 {
		t.Fatalf("archive entries = %d, want 2", result.ArchiveEntries)
	}
	if len(result.ArchiveItems) == 0 || result.ArchiveItems[0].Name == "" {
		t.Fatalf("missing nested archive evidence: %#v", result.ArchiveItems)
	}
}

func TestAnalyzeZipBombReturnsCouldNotCheck(t *testing.T) {
	data := zipBytes(t, "payload.bin", []byte("x"))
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
	path := filepath.Join(t.TempDir(), "oversized.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != CouldNotCheck {
		t.Fatalf("verdict = %q, want %q; result: %#v", result.Verdict, CouldNotCheck, result)
	}
}

func TestAnalyzePlainTextReturnsCaveatedNoWarningResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("A harmless note for a unit test.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := Analyze(path)
	if result.Verdict != NoWarningSignsFound || !result.ChecksReady {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Message == "" || result.SHA256 == "" {
		t.Fatalf("missing message or hash: %#v", result)
	}
}

func TestAnalyzeUnavailableAndNonRegularFilesFailClosed(t *testing.T) {
	if got := Analyze(filepath.Join(t.TempDir(), "missing")).Verdict; got != CouldNotCheck {
		t.Fatalf("missing-file verdict = %q, want %q", got, CouldNotCheck)
	}
	if got := Analyze(t.TempDir()).Verdict; got != CouldNotCheck {
		t.Fatalf("directory verdict = %q, want %q", got, CouldNotCheck)
	}
}

func harmlessPE() []byte {
	data := make([]byte, 0x100)
	copy(data[:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	copy(data[0x40:0x44], []byte{'P', 'E', 0, 0})
	return data
}

func zipBytes(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	w := zip.NewWriter(&output)
	entry, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
