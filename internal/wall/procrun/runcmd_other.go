//go:build !unix

package procrun

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

const defaultRunCmdOutputLimit = 64 << 10

// RunCmd runs name with args bounded by ctx, capping combined stdout/stderr at
// 64 KiB and enforcing WaitDelay so pipe drains cannot stall probing.
func RunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	buf := NewBoundedBuffer(defaultRunCmdOutputLimit)
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.WaitDelay = 250 * time.Millisecond
	err := cmd.Run()
	out := []byte(buf.String())
	if err != nil {
		return out, fmt.Errorf("run %s: %w", name, err)
	}
	return out, nil
}
