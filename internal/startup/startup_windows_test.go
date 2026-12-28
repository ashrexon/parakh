//go:build windows

package startup

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestStartAtLoginIsOptInAndCanBeDisabled(t *testing.T) {
	if !Supported() {
		t.Fatal("Windows startup setting should be supported")
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	var previous string
	var hadPrevious bool
	if err == nil {
		previous, _, err = key.GetStringValue(runValue)
		hadPrevious = err == nil
		_ = key.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadPrevious {
			_ = SetEnabled(false)
			if restore, _, openErr := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE); openErr == nil {
				_ = restore.SetStringValue(runValue, previous)
				_ = restore.Close()
			}
		} else {
			_ = SetEnabled(false)
		}
	})

	if err := SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if enabled, err := Enabled(); err != nil || enabled {
		t.Fatalf("startup should be off by default after disable: enabled=%v err=%v", enabled, err)
	}
	if err := SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	if enabled, err := Enabled(); err != nil || !enabled {
		t.Fatalf("startup did not enable: enabled=%v err=%v", enabled, err)
	}
	key, err = registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	command, _, err := key.GetStringValue(runValue)
	_ = key.Close()
	executable, executableErr := os.Executable()
	if err != nil || executableErr != nil || !strings.HasSuffix(command, ` --background`) || !strings.Contains(command, executable) {
		t.Fatalf("startup command = %q, error=%v; want this app with background mode", command, err)
	}
}
