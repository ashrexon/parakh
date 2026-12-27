package history

import (
	"path/filepath"
	"testing"

	"github.com/ashrexon/parakh/internal/scan"
)

func TestHistoryRoundTripDoesNotNeedOriginalPath(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "private", "history.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	want := scan.Result{
		FileName: "invoice.pdf.exe",
		SHA256:   "abc123",
		Verdict:  scan.DontOpen,
		Message:  "Don't open this file.",
		Reasons:  []scan.Reason{{Code: "name-trick", Message: "The name is misleading."}},
	}
	added, err := store.Add(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(added.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Result.FileName != want.FileName || got.Result.SHA256 != want.SHA256 || got.Result.Verdict != want.Verdict {
		t.Fatalf("round trip mismatch: got %#v", got.Result)
	}
	if err := store.Delete(added.ID); err != nil {
		t.Fatal(err)
	}
	if records, err := store.List(10); err != nil || len(records) != 0 {
		t.Fatalf("deleted history remains: records=%d err=%v", len(records), err)
	}
}

func TestHistoryRetentionBound(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for i := 0; i < maxRecords+2; i++ {
		if _, err := store.Add(scan.Result{FileName: "note.txt", Verdict: scan.NoWarningSignsFound, Message: "No warning signs found."}); err != nil {
			t.Fatal(err)
		}
	}
	records, err := store.List(maxRecords)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != maxRecords || records[0].ID != maxRecords+2 {
		t.Fatalf("retention mismatch: len=%d newest ID=%d", len(records), records[0].ID)
	}
}
