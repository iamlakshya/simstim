//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package procrun

// waitUnreaped has no non-reaping exit wait on this system, so Reap falls
// back to cmd.Wait alone.
func waitUnreaped(int) {}
