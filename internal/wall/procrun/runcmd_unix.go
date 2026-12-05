//go:build unix

package procrun

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"syscall"
	"time"
)

const defaultRunCmdOutputLimit = 64 << 10

// RunCmdStdio runs name with args bounded by ctx, directing stdin, stdout and
// stderr to the supplied streams. Cancellation and reaping are synchronised
// through ProcessGuard so signalling never races onto a recycled process-group
// ID, surviving descendants in the child's process group are terminated before
// the leader PID is released (also on ordinary exit), and WaitDelay bounds
// pipe drains if a detached descendant still holds a pipe open.
func RunCmdStdio(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("run %s: %w", name, err)
	}
	// Use WithoutCancel so os/exec does not spawn its own watchCtx goroutine
	// racing cmd.Wait(); cancellation is coordinated through ProcessGuard below.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("run %s: %w", name, err)
	}
	var guard ProcessGuard
	guard.SetPID(cmd.Process.Pid)
	done := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		_, _ = guard.WithLivePID(done, func(pid int) error {
			return syscall.Kill(-pid, syscall.SIGKILL)
		})
	})
	err := guard.Reap(cmd)
	close(done)
	stopCancel()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("run %s (%w): %w", name, cerr, err)
		}
		return fmt.Errorf("run %s: %w", name, err)
	}
	return nil
}

// RunCmdIO runs name with args bounded by ctx, directing stdout and stderr to
// the supplied writers under ProcessGuard process-group isolation.
func RunCmdIO(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	return RunCmdStdio(ctx, nil, stdout, stderr, name, args...)
}

// RunCmd runs name with args bounded by ctx, capping combined stdout/stderr at
// 64 KiB, killing the child's entire process group on cancellation, and
// enforcing WaitDelay so descendants holding inherited pipes cannot stall
// probing past ctx's deadline.
func RunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	buf := NewBoundedBuffer(defaultRunCmdOutputLimit)
	err := RunCmdIO(ctx, buf, buf, name, args...)
	return []byte(buf.String()), err
}
