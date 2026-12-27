package appcore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/scan"
)

func TestCheckFileStoresOnlyResultAndBuildsReport(t *testing.T) {
	store, err := history.Open(filepath.Join(t.TempDir(), "history.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	service, err := New(store, "worker", func(path, worker string) scan.Result {
		if worker != "worker" || path != "/private/user/Downloads/invoice.pdf.exe" {
			t.Fatalf("unexpected arguments: %q %q", path, worker)
		}
		return scan.Result{FileName: "invoice.pdf.exe", SHA256: "abc123", Verdict: scan.DontOpen, Message: "Don't open this file.\nFORGED REPORT LINE", Reasons: []scan.Reason{{Code: "document-name-before-active-extension", Message: "The name is misleading.\nFORGED REASON"}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := service.CheckFile("/private/user/Downloads/invoice.pdf.exe")
	if err != nil || !response.HistorySaved || response.Result.Verdict != scan.DontOpen {
		t.Fatalf("check response = %#v, err=%v", response, err)
	}
	report, err := service.ReportText(response.HistoryID, "en")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(report, "/private/user") || !strings.Contains(report, "SHA-256: abc123") || !strings.Contains(report, "Verdict: Don’t open") || strings.Contains(report, "\nFORGED") {
		t.Fatalf("report missing privacy or verdict property: %s", report)
	}
	hindi, err := service.ReportText(response.HistoryID, "hi")
	if err != nil || !strings.Contains(hindi, "परख फ़ाइल जाँच रिपोर्ट") || !strings.Contains(hindi, "न खोलें") || strings.Contains(hindi, "DON'T OPEN") {
		t.Fatalf("Hindi report was not localized: %s (err=%v)", hindi, err)
	}
}

func TestReportFilenameUsesBasename(t *testing.T) {
	if got := ReportFilename("C:\\Users\\someone\\budget.docx"); got != "budget-parakh-report.txt" {
		t.Fatalf("unexpected report filename: %q", got)
	}
}

func TestCheckTargetScansFolderItemsSeparatelyAndWithinCap(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"one.txt", "nested/two.txt"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("not opened by this test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := history.Open(filepath.Join(t.TempDir(), "history.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	service, err := New(store, "worker", func(path, _ string) scan.Result {
		return scan.Result{FileName: filepath.Base(path), Verdict: scan.NoWarningSignsFound, Message: "No warning signs found by available checks."}
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := service.CheckTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Results) != 2 || batch.Limited || batch.NoticeCode != "folder-results" || !strings.Contains(batch.Notice, "Each file has its own result") {
		t.Fatalf("folder batch = %#v", batch)
	}
	seen := map[string]bool{}
	for _, result := range batch.Results {
		seen[result.Result.FileName] = true
	}
	if !seen["one.txt"] || !seen["two.txt"] {
		t.Fatalf("folder items were not checked separately: %#v", batch.Results)
	}
}

func TestCheckTargetStopsAtFolderItemLimit(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxFolderFiles+1; i++ {
		path := filepath.Join(root, fmt.Sprintf("item-%03d.txt", i))
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	service, err := New(nil, "worker", func(path, _ string) scan.Result {
		return scan.Result{FileName: filepath.Base(path), Verdict: scan.NoWarningSignsFound, Message: "No warning signs found by available checks."}
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := service.CheckTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Limited || len(batch.Results) != maxFolderFiles || !strings.Contains(batch.Notice, "did not check the rest") {
		t.Fatalf("folder cap was not disclosed: %#v", batch)
	}
}

func TestCheckTargetBoundsFolderMetadataTraversal(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxFolderEntries+1; i++ {
		if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("empty-%04d", i)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	called := false
	service, err := New(nil, "worker", func(path, _ string) scan.Result {
		called = true
		return scan.Result{FileName: filepath.Base(path), Verdict: scan.NoWarningSignsFound, Message: "No warning signs found by available checks."}
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := service.CheckTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Limited || len(batch.Results) != 0 || called || !strings.Contains(batch.Notice, "No clean result was produced") {
		t.Fatalf("empty folder traversal limit was not fail-closed: %#v called=%v", batch, called)
	}
}

func TestReadDirectoryEntriesDoesNotReturnPastLimit(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"one", "two", "three", "four"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, overflow, err := readDirectoryEntries(root, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !overflow {
		t.Fatalf("bounded read = %d entries, overflow=%v; want 2 and true", len(entries), overflow)
	}
}
