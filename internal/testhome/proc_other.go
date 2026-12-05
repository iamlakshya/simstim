//go:build unix && !linux

package testhome

func processIsZombie(int) bool { return false }
