//go:build !unix

package supply

import (
	"context"
	"fmt"
	"os/exec"
)

func runBoundedProbeCmd(ctx context.Context, name string, args ...string) (string, error) {
	buf := &erofsBoundedBuf{limit: erofsProbeOutputLimit}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.WaitDelay = erofsProbeWaitDelay
	if err := cmd.Run(); err != nil {
		return buf.String(), fmt.Errorf("run %s: %w", name, err)
	}
	return buf.String(), nil
}
