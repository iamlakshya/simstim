//go:build !unix

package client

import (
	"context"
	"os/exec"
	"runtime"
	"time"
)

func hookShellCommand(ctx context.Context, run string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/c", run)
	}
	return exec.CommandContext(ctx, "sh", "-c", run)
}

func ownHookGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}
