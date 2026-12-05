//go:build linux

package guest

import "golang.org/x/sys/unix"

func setGuestWallTime(unixNano int64) {
	if unixNano <= 0 {
		return
	}
	ts := unix.NsecToTimespec(unixNano)
	_ = unix.ClockSettime(unix.CLOCK_REALTIME, &ts)
}
