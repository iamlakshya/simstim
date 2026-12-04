//go:build unix && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package client

func waitOwnedPIDUnreaped(int) bool { return false }
