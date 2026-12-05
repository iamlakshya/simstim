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

var (
	waitOwnedPIDUnreapedFn         = waitOwnedPIDUnreaped
	killProcessGroupFn             = func(pid int) error { return syscall.Kill(-pid, syscall.SIGKILL) }
	ownedProcessGroupDoneOnEPERMFn = ownedProcessGroupDoneOnEPERM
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
	var obsErr error
	if pid <= 1 {
		obsErr = fmt.Errorf("invalid started pid %d", pid)
	} else {
		obsErr = waitOwnedPIDUnreapedFn(pid)
	}
	mu.Lock()
	killErr := killOwnedProcessGroup(pid)
	released = true
	mu.Unlock()
	if errors.Is(killErr, os.ErrProcessDone) {
		killErr = nil
	}
	waitErr := cmd.Wait()
	if obsErr != nil || killErr != nil {
		cleanupErr := fmt.Errorf("%w: %w", errOwnedGroupCleanup, errors.Join(obsErr, killErr))
		return fmt.Errorf("run command: %w", errors.Join(cleanupErr, waitErr))
	}
	if waitErr != nil {
		return fmt.Errorf("run command: %w", waitErr)
	}
	return nil
}

func killOwnedProcessGroup(pid int) error {
	if pid <= 1 || pid == syscall.Getpgrp() {
		return os.ErrProcessDone
	}
	if err := killProcessGroupFn(pid); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		if errors.Is(err, syscall.EPERM) && ownedProcessGroupDoneOnEPERMFn(pid) {
			return os.ErrProcessDone
		}
		return fmt.Errorf("kill process group %d: %w", pid, err)
	}
	return nil
}
