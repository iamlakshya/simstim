//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package client

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitTokenLoginUnreaped blocks until pid has exited while leaving it unreaped
// so killTokenLoginGroup can signal -pid before cmd.Wait releases the PID.
func waitTokenLoginUnreaped(pid int) bool {
	kq, err := unix.Kqueue()
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(kq) }()
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		return errors.Is(err, unix.ESRCH)
	}
	out := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, nil, out, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil && n > 0
	}
}
