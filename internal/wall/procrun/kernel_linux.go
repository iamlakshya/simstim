//go:build linux

package procrun

import "golang.org/x/sys/unix"

// KernelRelease returns the running Linux kernel release string (uname -r),
// or "" if uname fails.
func KernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}
