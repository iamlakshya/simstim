//go:build unix

package supply

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
)

func runBoundedProbeCmd(ctx context.Context, name string, args ...string) (string, error) {
	buf := &erofsBoundedBuf{limit: erofsProbeOutputLimit}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = erofsProbeWaitDelay
	if err := cmd.Run(); err != nil {
		return buf.String(), fmt.Errorf("run %s: %w", name, err)
	}
	return buf.String(), nil
}
