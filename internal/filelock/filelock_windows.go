//go:build windows

package filelock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// TryLockFile attempts a non-blocking LockFileEx lock on the first byte of f
// (exclusive when exclusive is true, shared otherwise). It returns (false, nil)
// when another handle holds a conflicting lock.
func TryLockFile(f *os.File, exclusive bool) (bool, error) {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, new(windows.Overlapped))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err //nolint:wrapcheck // callers wrap with lock path
}

// UnlockFile releases the LockFileEx lock held on the first byte of f.
func UnlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped)) //nolint:wrapcheck // callers wrap or ignore release error
}
