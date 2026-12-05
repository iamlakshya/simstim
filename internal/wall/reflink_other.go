//go:build !linux

package wall

// ProbeReflink returns false on non-Linux hosts.
func ProbeReflink(string) bool { return false }
