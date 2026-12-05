//go:build unix && !darwin

package client

// ownedProcessGroupDoneOnEPERM returns false on non-Darwin Unix platforms so
// EPERM from kill(-pid, SIGKILL) is always surfaced as a cleanup failure.
func ownedProcessGroupDoneOnEPERM(int) bool {
	return false
}
