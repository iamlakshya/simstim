//go:build !linux

package wall

// KernelRelease returns "" on non-Linux hosts.
func KernelRelease() string { return "" }
