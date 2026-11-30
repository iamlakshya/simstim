//go:build linux

package guest

import "golang.org/x/sys/unix"

func syncGuestFS() {
	unix.Sync()
}
