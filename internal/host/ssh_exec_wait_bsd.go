//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package host

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitBeforeReap blocks until child pid has exited without reaping it, using
// kqueue EVFILT_PROC/NOTE_EXIT so pid and its process group stay reserved
// until cmd.Wait reaps the zombie.
func waitBeforeReap(pid int) bool {
	if pid <= 0 {
		return false
	}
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
