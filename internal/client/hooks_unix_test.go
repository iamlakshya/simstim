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
)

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
