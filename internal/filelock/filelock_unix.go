//go:build !windows

package filelock

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// TryLockFile attempts a non-blocking advisory lock on f (exclusive when
// exclusive is true, shared otherwise), retrying on EINTR. It returns (false, nil)
// when another handle holds a conflicting lock.
func TryLockFile(f *os.File, exclusive bool) (bool, error) {
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	for {
		err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return false, nil
		}
		return false, err //nolint:wrapcheck // callers wrap with lock path
	}
}

// UnlockFile releases the advisory lock held on f.
func UnlockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN) //nolint:wrapcheck // callers wrap or ignore release error
}
