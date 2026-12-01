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

// RunCmdIO runs name with args bounded by ctx, directing stdout and stderr to
// the supplied writers, killing the child's entire process group on
// cancellation, and enforcing WaitDelay so descendants holding inherited pipes
// cannot stall callers past ctx's deadline.
func RunCmdIO(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s: %w", name, err)
	}
	return nil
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
