//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package procrun

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitUnreaped blocks until pid has exited but leaves it unreaped, so Reap can
// invalidate the PID before cmd.Wait releases it to the system. It watches the
// process with a kqueue EVFILT_PROC/NOTE_EXIT event, the BSD and macOS
// counterpart of Linux waitid(WEXITED|WNOWAIT). It returns true only when exit
// was observed (or registration saw ESRCH because pid already exited); on any
// kqueue or kevent error it returns false so ProcessGuard keeps the PID live
// while cmd.Wait runs.
func waitUnreaped(pid int) bool {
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
