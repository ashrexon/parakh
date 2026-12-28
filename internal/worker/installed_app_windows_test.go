//go:build windows

package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ashrexon/parakh/internal/history"
	"github.com/ashrexon/parakh/internal/scan"
)

func TestInstalledAppWatcherDetectsDroppedFile(t *testing.T) {
	if os.Getenv("PARAKH_TEST_INSTALLED_APP_RUNNING") != "1" {
		t.Skip("only runs against the installed Parakh process in Windows CI")
	}
	watchDir := os.Getenv("PARAKH_TEST_WATCH_DIR")
	if watchDir == "" {
		t.Fatal("Windows CI did not provide the installed-app watch folder")
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	store, err := history.Open(filepath.Join(configDir, "Parakh", "history.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	path := filepath.Join(watchDir, fmt.Sprintf("invoice-%d.pdf", time.Now().UnixNano()))
	if err := os.WriteFile(path, harmlessPEFixture(), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		records, err := store.List(500)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Result.FileName == filepath.Base(path) {
				if record.Result.Verdict != scan.DontOpen || !record.Result.ChecksReady {
					t.Fatalf("installed watcher result = %#v; want a completed Don't open result", record.Result)
				}
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("installed Parakh did not detect and check the new watched-folder file")
}
