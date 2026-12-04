//go:build unix

package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/schema"
)

func assertOwnedChildReaped(t *testing.T, pidFile string) {
	t.Helper()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("child pid = %q (%v)", string(raw), err)
	}
	// Poll briefly for the kernel to finish tearing down the SIGKILLed descendant.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(childPID, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(childPID, syscall.SIGKILL)
	t.Fatalf("background descendant pid %d survived runOwnedCmd exit", childPID)
}

func TestRunOwnedCmdKillsGroupBeforeReapAndGuardsCancel(t *testing.T) {
	// 1. Guard pid <= 1, own pgrp, and ESRCH -> os.ErrProcessDone.
	for _, bad := range []int{-1, 0, 1, syscall.Getpgrp()} {
		if err := killOwnedProcessGroup(bad); !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("killOwnedProcessGroup(%d) = %v, want os.ErrProcessDone", bad, err)
		}
	}
	// Spawn and reap a short-lived process group leader so its pgid yields ESRCH.
	gone := exec.Command("/bin/sh", "-c", "exit 0")
	gone.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := gone.Run(); err != nil {
		t.Fatalf("gone.Run: %v", err)
	}
	if err := killOwnedProcessGroup(gone.Process.Pid); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("killOwnedProcessGroup(exited pgid) = %v, want os.ErrProcessDone", err)
	}

	// 2. Background descendant in leader's pgrp is killed before leader PID is reaped.
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c",
		"sleep 30 >/dev/null 2>&1 </dev/null & echo $! > "+ShellQuote(pidFile)+"; exit 0")
	if err := runOwnedCmd(cmd, 2*time.Second, true); err != nil {
		t.Fatalf("runOwnedCmd: %v", err)
	}
	assertOwnedChildReaped(t, pidFile)

	// 3. Observation failure still kills the owned process group before reaping
	// and surfaces the error instead of returning success.
	t.Run("observation failure kills group before reap and surfaces error", func(t *testing.T) {
		simErr := errors.New("simulated kqueue failure")
		orig := waitOwnedPIDUnreapedFn
		waitOwnedPIDUnreapedFn = func(pid int) error {
			// Let the shell finish spawning its background child and exit 0
			// while still unreaped, then inject an observation failure.
			_ = orig(pid)
			return simErr
		}
		t.Cleanup(func() { waitOwnedPIDUnreapedFn = orig })

		obsPIDFile := filepath.Join(t.TempDir(), "obs-child.pid")
		obsCmd := exec.CommandContext(context.Background(), "/bin/sh", "-c",
			"sleep 30 >/dev/null 2>&1 </dev/null & echo $! > "+ShellQuote(obsPIDFile)+"; exit 0")
		err := runOwnedCmd(obsCmd, 2*time.Second, true)
		if !errors.Is(err, simErr) || !errors.Is(err, errOwnedGroupCleanup) {
			t.Fatalf("runOwnedCmd on observation failure = %v, want wrapped %v", err, simErr)
		}
		assertOwnedChildReaped(t, obsPIDFile)

		hookPIDFile := filepath.Join(t.TempDir(), "hook-child.pid")
		ev := BuildHookEvent(HookInput{
			Event:   LaptopHookStop,
			Host:    "dev",
			Session: schema.AlertEventSession{ID: "s1", Name: "w1", Agent: "shell"},
		})
		fails := RunLaptopHooks(context.Background(), []HookConfig{{
			Run: "sleep 30 >/dev/null 2>&1 </dev/null & echo $! > " + ShellQuote(hookPIDFile) + "; exit 0",
		}}, ev, HookRunOptions{Env: os.Environ()})
		if len(fails) != 1 || !errors.Is(fails[0].Err, simErr) {
			t.Fatalf("RunLaptopHooks on observation failure = %+v, want 1 failure wrapping %v", fails, simErr)
		}
		assertOwnedChildReaped(t, hookPIDFile)
	})
}
