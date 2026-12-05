//go:build unix

package supervisor

import (
	"errors"
	"syscall"
)

// slotPIDAlive checks whether pid is still running across UID boundaries
// (EPERM means the process exists under another UID, such as a slot account).
func slotPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
