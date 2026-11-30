//go:build unix

package client

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

func hookShellCommand(ctx context.Context, run string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", run)
}

// ownHookGroup runs cmd in its own process group so a timeout kills the hook
// and any subprocesses it spawned.
func ownHookGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
}
