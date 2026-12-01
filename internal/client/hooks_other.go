//go:build !unix && !windows

package client

import (
	"context"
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
	return err
}
