//go:build !unix

package microvm

import (
	"os"
	"os/exec"
)

// SetProcessGroup is a no-op on non-Unix platforms.
func SetProcessGroup(*exec.Cmd) {}

// KillProcessGroup falls back to p.Kill on non-Unix platforms.
func KillProcessGroup(p *os.Process) {
	if p != nil {
		_ = p.Kill()
	}
}
