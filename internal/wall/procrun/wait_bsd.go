//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package procrun

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitUnreaped blocks until pid has exited but leaves it unreaped, so Reap can
// invalidate the PID before cmd.Wait releases it to the system. It watches the
// process with a kqueue EVFILT_PROC/NOTE_EXIT event, the BSD and macOS
// counterpart of Linux waitid(WEXITED|WNOWAIT). If the watch cannot be set up
// (for example the process is already gone), it returns at once.
func waitUnreaped(pid int) {
	kq, err := unix.Kqueue()
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(kq) }()
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		return
	}
	out := make([]unix.Kevent_t, 1)
	for {
		_, err := unix.Kevent(kq, nil, out, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return
	}
}
