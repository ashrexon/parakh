//go:build windows

package worker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestContainWorkerWithLimitsRejectsZeroLimits(t *testing.T) {
	process, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for _, limits := range []struct {
		memory uintptr
		cpu    int64
	}{
		{memory: 0, cpu: 1},
		{memory: 1, cpu: 0},
	} {
		if _, err := containWorkerWithLimits(process, limits.memory, limits.cpu); err == nil {
			t.Fatalf("accepted invalid worker limits: %#v", limits)
		}
	}
}

func TestWorkerJobObjectEnforcesCPUTimeLimit(t *testing.T) {
	assertLimitedHelperStops(t, "spin", uintptr(2<<30), 100_000)
}

func TestWorkerJobObjectEnforcesMemoryLimit(t *testing.T) {
	assertLimitedHelperStops(t, "allocate", uintptr(128<<20), 60*10_000_000)
}

func assertLimitedHelperStops(t *testing.T, mode string, memory uintptr, cpu int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=TestWorkerSupervisorHelper", "--", mode)
	if err := command.Start(); err != nil {
		t.Fatalf("start %s helper: %v", mode, err)
	}
	release, err := containWorkerWithLimits(command.Process, memory, cpu)
	if err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("apply %s Job Object limits: %v", mode, err)
	}
	defer release()
	if err := command.Wait(); err == nil {
		t.Fatalf("%s helper exited successfully despite its Job Object limit", mode)
	} else if ctx.Err() != nil {
		t.Fatalf("%s helper was not stopped by its Job Object limit: %v", mode, errors.Join(err, ctx.Err()))
	}
}
