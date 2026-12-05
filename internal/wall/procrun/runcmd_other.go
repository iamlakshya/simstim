//go:build !unix

package procrun

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"time"
)

const defaultRunCmdOutputLimit = 64 << 10

// RunCmdStdio runs name with args bounded by ctx, directing stdin, stdout and
// stderr to the supplied streams and enforcing WaitDelay so pipe drains cannot
// stall callers past ctx's deadline.
func RunCmdStdio(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s: %w", name, err)
	}
	return nil
}

// RunCmdIO runs name with args bounded by ctx, directing stdout and stderr to
// the supplied writers and enforcing WaitDelay so pipe drains cannot stall
// callers past ctx's deadline.
func RunCmdIO(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	return RunCmdStdio(ctx, nil, stdout, stderr, name, args...)
}

// RunCmd runs name with args bounded by ctx, capping combined stdout/stderr at
// 64 KiB and enforcing WaitDelay so pipe drains cannot stall probing.
func RunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	buf := NewBoundedBuffer(defaultRunCmdOutputLimit)
	err := RunCmdIO(ctx, buf, buf, name, args...)
	return []byte(buf.String()), err
}
