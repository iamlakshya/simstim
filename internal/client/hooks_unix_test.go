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

	// 2. Short-lived command with no background children succeeds (exercising
	// zombie-only process-group cleanup on macOS), and a background descendant
	// in the leader's pgrp is killed before the leader PID is reaped.
	plainCmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 0")
	if err := runOwnedCmd(plainCmd, 2*time.Second, true); err != nil {
		t.Fatalf("runOwnedCmd(plain exit 0): %v", err)
	}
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

	// 4. EPERM from kill(-pgid, SIGKILL) is treated as os.ErrProcessDone only
	// when the platform probe confirms no live group members remain; real
	// EPERM (such as a live process owned by another user) must remain an error.
	t.Run("EPERM respects group-membership probe", func(t *testing.T) {
		if ownedProcessGroupDoneOnEPERM(syscall.Getpgrp()) {
			t.Fatalf("ownedProcessGroupDoneOnEPERM(own live pgrp) = true, want false")
		}

		origKill := killProcessGroupFn
		origProbe := ownedProcessGroupDoneOnEPERMFn
		t.Cleanup(func() {
			killProcessGroupFn = origKill
			ownedProcessGroupDoneOnEPERMFn = origProbe
		})

		testPID := syscall.Getpgrp() + 1
		if testPID <= 1 {
			testPID = 2
		}

		var probed []int
		killProcessGroupFn = func(int) error { return syscall.EPERM }
		ownedProcessGroupDoneOnEPERMFn = func(pid int) bool {
			probed = append(probed, pid)
			return true
		}

		if err := killOwnedProcessGroup(testPID); !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("killOwnedProcessGroup(zombie-only EPERM) = %v, want os.ErrProcessDone", err)
		}
		if len(probed) != 1 || probed[0] != testPID {
			t.Fatalf("probed pids = %v, want [%d]", probed, testPID)
		}

		probed = nil
		doneCmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 0")
		if err := runOwnedCmd(doneCmd, 2*time.Second, true); err != nil {
			t.Fatalf("runOwnedCmd(zombie-only EPERM) = %v, want nil", err)
		}
		if len(probed) != 1 || probed[0] != doneCmd.Process.Pid {
			t.Fatalf("runOwnedCmd probed pids = %v, want [%d]", probed, doneCmd.Process.Pid)
		}

		probed = nil
		ownedProcessGroupDoneOnEPERMFn = func(pid int) bool {
			probed = append(probed, pid)
			return false
		}
		err := killOwnedProcessGroup(testPID)
		if !errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("killOwnedProcessGroup(live-member EPERM) = %v, want syscall.EPERM", err)
		}
		if len(probed) != 1 || probed[0] != testPID {
			t.Fatalf("probed pids = %v, want [%d]", probed, testPID)
		}

		probed = nil
		failCmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 0")
		err = runOwnedCmd(failCmd, 2*time.Second, true)
		if !errors.Is(err, errOwnedGroupCleanup) || !errors.Is(err, syscall.EPERM) {
			t.Fatalf("runOwnedCmd(live-member EPERM) = %v, want wrapped errOwnedGroupCleanup + EPERM", err)
		}
		if len(probed) != 1 || probed[0] != failCmd.Process.Pid {
			t.Fatalf("runOwnedCmd probed pids = %v, want [%d]", probed, failCmd.Process.Pid)
		}
	})
}
