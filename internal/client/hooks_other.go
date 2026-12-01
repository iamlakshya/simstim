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
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if err != nil {
		return fmt.Errorf("run hook command: %w", err)
	}
	return nil
}
