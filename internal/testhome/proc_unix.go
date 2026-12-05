//go:build unix

package testhome

import (
	"errors"
	"syscall"
	"time"
)

// ProcessAlive reports whether pid refers to a live, non-zombie process.
// In containers without a PID 1 reaper (--init), a killed orphan remains as a
// zombie where kill(pid, 0) still succeeds; on Linux ProcessAlive checks
// /proc/<pid>/stat and treats Z/X/x states as gone.
func ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false
	}
	return !processIsZombie(pid)
}

// WaitProcessGone polls ProcessAlive until pid is gone (or a zombie on Linux)
// or timeout elapses, reporting whether the process is no longer live.
func WaitProcessGone(pid int, timeout time.Duration) bool {
	if !ProcessAlive(pid) {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if !ProcessAlive(pid) {
			return true
		}
	}
	return !ProcessAlive(pid)
}
