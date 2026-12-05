//go:build !unix

package supervisor

func slotPIDAlive(int) bool { return false }
