//go:build !unix && !windows

package client

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

func hookShellCommand(ctx context.Context, run string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", run)
}

func runHookCmd(cmd *exec.Cmd) error {
	if err := runOwnedCmd(cmd, 2*time.Second, true); err != nil {
		return fmt.Errorf("run hook command: %w", err)
	}
	return nil
}

func runOwnedCmd(cmd *exec.Cmd, waitDelay time.Duration, _ bool) error {
	cmd.WaitDelay = waitDelay
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run command: %w", err)
	}
	return nil
}
