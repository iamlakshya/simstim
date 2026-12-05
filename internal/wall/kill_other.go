//go:build !linux

package wall

import "os"

// KillProcessTree terminates rootPID on non-Linux hosts.
func KillProcessTree(rootPID int) {
	if rootPID <= 0 {
		return
	}
	if p, err := os.FindProcess(rootPID); err == nil {
		_ = p.Kill()
	}
}
