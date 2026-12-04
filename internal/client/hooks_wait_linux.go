//go:build linux

package client

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// waitOwnedPIDUnreaped blocks until pid has exited while leaving it unreaped
// so killOwnedProcessGroup can signal -pid before cmd.Wait releases the PID.
func waitOwnedPIDUnreaped(pid int) bool {
	var siginfo [128]byte
	for {
		//nolint:gosec // G103: Linux waitid(2) takes a pointer to siginfo_t.
		_, _, errno := unix.Syscall6(
			unix.SYS_WAITID,
			unix.P_PID,
			uintptr(pid),
			uintptr(unsafe.Pointer(&siginfo[0])),
			unix.WEXITED|unix.WNOWAIT,
			0,
			0,
		)
		if errno == unix.EINTR {
			continue
		}
		return errno == 0 || errno == unix.ECHILD
	}
}
