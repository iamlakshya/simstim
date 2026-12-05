//go:build windows

package filelock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockByteOffset places the mandatory Windows byte-range lock past lock-file
// metadata written at offset 0 (such as the holder operation name in LockHost)
// so contending processes can still read the holder name when LockFileEx
// reports ERROR_LOCK_VIOLATION, matching advisory flock(2) semantics on Unix.
const lockByteOffset uint32 = 0x7FFFFFFF

func lockOverlapped() *windows.Overlapped {
	return &windows.Overlapped{Offset: lockByteOffset}
}

// TryLockFile attempts a non-blocking LockFileEx lock on a sentinel byte of f
// (exclusive when exclusive is true, shared otherwise). It returns (false, nil)
// when another handle holds a conflicting lock.
func TryLockFile(f *os.File, exclusive bool) (bool, error) {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, lockOverlapped())
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err //nolint:wrapcheck // callers wrap with lock path
}

// UnlockFile releases the LockFileEx lock held on the sentinel byte of f.
func UnlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, lockOverlapped()) //nolint:wrapcheck // callers wrap or ignore release error
}
