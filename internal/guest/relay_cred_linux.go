//go:build linux

package guest

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func chownOpenFileForAgent(f *os.File) error {
	if os.Geteuid() == 0 {
		if err := f.Chown(GuestAgentUID, GuestAgentGID); err != nil {
			return fmt.Errorf("chown paste file: %w", err)
		}
	}
	return nil
}

// openSelfPidfd opens a Linux pidfd pinning this guest init process so a
// host-namespace holder can authenticate wall-init by kernel process identity
// rather than by reusable PID number.
func openSelfPidfd() (*os.File, error) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return nil, fmt.Errorf("open guest init pidfd: %w", err)
	}
	return os.NewFile(uintptr(fd), "guest-init-pidfd"), nil
}
