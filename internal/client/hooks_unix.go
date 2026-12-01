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
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if err != nil {
		return fmt.Errorf("run hook command: %w", err)
	}
	return nil
}
