//go:build !linux

package procrun

// KernelRelease returns "" on non-Linux hosts.
func KernelRelease() string { return "" }
