//go:build !linux

package procrun

func waitUnreaped(int) {}
