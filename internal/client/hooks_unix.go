//go:build unix

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

func hookShellCommand(ctx context.Context, run string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", run)
}

// runHookCmd runs cmd in its own process group and terminates the whole group
// on timeout, cancellation, ErrWaitDelay or normal exit so background children
// cannot outlive the hook run.
func runHookCmd(cmd *exec.Cmd) error {
	if err := runOwnedCmd(cmd, 2*time.Second, true); err != nil {
		return fmt.Errorf("run hook command: %w", err)
	}
	return nil
}

// runOwnedCmd runs cmd with WaitDelay and, when isolateTree is true, in its
// own process group so the entire descendant tree is killed before the leader
// PID is reaped (or on cancellation/timeout). Interactive TTY commands pass
// isolateTree=false to remain in the terminal's foreground process group and
// avoid SIGTTIN.
func runOwnedCmd(cmd *exec.Cmd, waitDelay time.Duration, isolateTree bool) error {
	cmd.WaitDelay = waitDelay
	if !isolateTree {
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("run command: %w", err)
		}
		return nil
	}

	var attr syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attr = *cmd.SysProcAttr
	}
	attr.Setpgid = true
	cmd.SysProcAttr = &attr

	var (
		mu       sync.Mutex
		released bool
	)
	cmd.Cancel = func() error {
		mu.Lock()
		defer mu.Unlock()
		if released || cmd.Process == nil {
			return os.ErrProcessDone
		}
		return killOwnedProcessGroup(cmd.Process.Pid)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("run command: %w", err)
	}
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	observed := pid > 1 && waitOwnedPIDUnreaped(pid)
	if observed {
		mu.Lock()
		_ = killOwnedProcessGroup(pid)
		released = true
		mu.Unlock()
	}
	err := cmd.Wait()
	if !observed {
		mu.Lock()
		released = true
		mu.Unlock()
	}
	if err != nil {
		return fmt.Errorf("run command: %w", err)
	}
	return nil
}

func killOwnedProcessGroup(pid int) error {
	if pid <= 1 || pid == syscall.Getpgrp() {
		return os.ErrProcessDone
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return fmt.Errorf("kill process group %d: %w", pid, err)
	}
	return nil
}
