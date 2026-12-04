//go:build unix && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package client

func waitTokenLoginUnreaped(int) bool { return false }
