//go:build unix

package client

import (
	"context"
	"fmt"
	"os/exec"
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
// own process group so the entire descendant tree is killed on cancellation,
// timeout or exit. Interactive TTY commands pass isolateTree=false to remain in
// the terminal's foreground process group and avoid SIGTTIN.
func runOwnedCmd(cmd *exec.Cmd, waitDelay time.Duration, isolateTree bool) error {
	cmd.WaitDelay = waitDelay
	if isolateTree {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	err := cmd.Run()
	if isolateTree && cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if err != nil {
		return fmt.Errorf("run command: %w", err)
	}
	return nil
}
