package watch

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestManagerWatchesNewStableFilesAndSkipsPartialNames(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(t.TempDir(), "watch-folders.json")
	checked := make(chan string, 4)
	manager, err := Open(statePath, root, func(path string) { checked <- path }, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.setIntervalForTest(10 * time.Millisecond)
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	partial := filepath.Join(root, "incoming.zip.crdownload")
	if err := os.WriteFile(partial, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	select {
	case path := <-checked:
		t.Fatalf("partial download was checked: %s", path)
	default:
	}

	complete := filepath.Join(root, "invoice.zip")
	if err := os.Rename(partial, complete); err != nil {
		t.Fatal(err)
	}
	select {
	case path := <-checked:
		if path != complete {
			t.Fatalf("checked %q, want %q", path, complete)
		}
	case <-time.After(time.Second):
		t.Fatal("stable completed file was not checked")
	}
	time.Sleep(60 * time.Millisecond)
	select {
	case path := <-checked:
		t.Fatalf("unchanged file was checked twice: %s", path)
	default:
	}
}

func TestPausedManagerDoesNotCheckUntilResumed(t *testing.T) {
	root := t.TempDir()
	checked := make(chan string, 1)
	manager, err := Open(filepath.Join(t.TempDir(), "watch.json"), root, func(path string) { checked <- path }, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.setIntervalForTest(10 * time.Millisecond)
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	manager.SetPaused(true)
	path := filepath.Join(root, "new-file.txt")
	if err := os.WriteFile(path, []byte("harmless paused watcher fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	select {
	case got := <-checked:
		t.Fatalf("paused watcher checked %q", got)
	default:
	}
	manager.SetPaused(false)
	select {
	case got := <-checked:
		if got != path {
			t.Fatalf("resumed watcher checked %q, want %q", got, path)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not check the file after resume")
	}
}

func TestManagerPersistsFolderChanges(t *testing.T) {
	base := t.TempDir()
	first := filepath.Join(base, "one")
	second := filepath.Join(base, "two")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(base, "config", "watch-folders.json")
	manager, err := Open(statePath, first, func(string) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AddFolder(second); err != nil {
		t.Fatal(err)
	}
	if err := manager.RemoveFolder(first); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(statePath, "", func(string) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	folders := reopened.Folders()
	if len(folders) != 1 || folders[0].Path != second {
		t.Fatalf("persisted folders = %#v", folders)
	}
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("settings permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestManagerRejectsSymlinkFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating directory symlinks may require elevated Windows privileges")
	}
	root := t.TempDir()
	real := filepath.Join(root, "real")
	link := filepath.Join(root, "link")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	manager, err := Open(filepath.Join(root, "settings.json"), "", func(string) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AddFolder(link); err == nil {
		t.Fatal("symlinked watch root was accepted")
	}
}

func TestReadFolderEntriesDoesNotReturnPastLimit(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxEntriesPerRoot+3; i++ {
		name := filepath.Join(root, fmt.Sprintf("file-%04d", i))
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, hitLimit, err := readFolderEntries(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != maxEntriesPerRoot || !hitLimit {
		t.Fatalf("bounded read = %d entries, hitLimit=%v; want %d and true", len(entries), hitLimit, maxEntriesPerRoot)
	}
}

func TestManagerDetectsNewFileInFolderWithOverTenThousandEntries(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 10_005; i++ {
		path := filepath.Join(root, fmt.Sprintf("existing-%05d.txt", i))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("create baseline item %d: %v", i, err)
		}
	}

	checked := make(chan string, 1)
	manager, err := Open(filepath.Join(t.TempDir(), "watch.json"), root, func(path string) { checked <- path }, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.seedFolderLocked(root)
	newPath := filepath.Join(root, "new-received-file.txt")
	if err := os.WriteFile(newPath, []byte("harmless watcher test"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range stableObservations {
		manager.poll()
	}
	select {
	case got := <-checked:
		if got != newPath {
			t.Fatalf("checked path = %q, want new item %q", got, newPath)
		}
	default:
		t.Fatal("new item was not detected in a watched folder with more than 10,000 entries")
	}
}
