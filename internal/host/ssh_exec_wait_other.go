//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package host

func waitBeforeReap(int) bool { return false }
