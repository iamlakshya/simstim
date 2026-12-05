//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package procrun

// waitUnreaped has no non-reaping exit wait on this system, so Reap keeps the
// PID live until cmd.Wait returns.
func waitUnreaped(int) bool { return false }
