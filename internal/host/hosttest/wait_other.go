//go:build !linux

package hosttest

func isProcessZombie(int) bool { return false }
