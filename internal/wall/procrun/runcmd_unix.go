//go:build unix

package procrun

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

const defaultRunCmdOutputLimit = 64 << 10

// RunCmd runs name with args bounded by ctx, capping combined stdout/stderr at
// 64 KiB, killing the child's entire process group on cancellation, and
// enforcing WaitDelay so descendants holding inherited pipes cannot stall
// probing past ctx's deadline.
func RunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	buf := NewBoundedBuffer(defaultRunCmdOutputLimit)
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 250 * time.Millisecond
	err := cmd.Run()
	out := []byte(buf.String())
	if err != nil {
		return out, fmt.Errorf("run %s: %w", name, err)
	}
	return out, nil
}
