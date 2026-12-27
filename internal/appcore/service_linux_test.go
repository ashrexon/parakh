//go:build linux

package appcore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ashrexon/parakh/internal/scan"
)

func TestFolderCheckDoesNotFollowSymlink(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "chosen")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "inside.txt")
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(inside, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked.txt")); err != nil {
		t.Fatal(err)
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
	if batch.Skipped != 1 || len(batch.Results) != 1 || batch.Results[0].Result.FileName != "inside.txt" {
		t.Fatalf("symlink was followed or not disclosed: %#v", batch)
	}
}
