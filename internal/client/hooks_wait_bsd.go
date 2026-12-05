//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package client

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// waitOwnedPIDUnreaped blocks until pid has exited while leaving it unreaped
// so killOwnedProcessGroup can signal -pid before cmd.Wait releases the PID.
func waitOwnedPIDUnreaped(pid int) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return fmt.Errorf("create kqueue for pid %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(kq) }()
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return fmt.Errorf("watch pid %d via kqueue: %w", pid, err)
	}
	out := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, nil, out, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("wait for pid %d via kqueue: %w", pid, err)
		}
		if n > 0 {
			return nil
		}
	}
}
