//go:build unix

package diag

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// closeBeforeRename reports whether turnOver must close the open file before
// renaming it. Unix allows renaming while holding the exclusive lock.
const closeBeforeRename = false

// markInUse takes a shared lock on f, an open debug file, until it is
// closed, so that the turnover of its folder leaves it alone, in this
// process and in any other. It waits for the lock: a turnover holds its
// own lock on a file only for the moment it takes to test and unlink it.
func markInUse(f *os.File) {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_SH)
		if !errors.Is(err, unix.EINTR) {
			return
		}
	}
}

// lockExclusive takes a non-blocking exclusive lock on f, an open trace file,
// so that only one writer appends to and rotates it at a time.
func lockExclusive(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return ErrFileInUse
		}
		return fmt.Errorf("lock trace file: %w", err)
	}
}

// inUse reports whether a File, or a writer, has path open: whether its
// lock is taken.
func inUse(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil
}

// removeIfUnused removes path while holding an exclusive lock on it across
// the identity check and unlink, so an active writer's file is never removed.
// A file that is already gone counts as removed.
func removeIfUnused(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	defer f.Close()
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return false
	}
	openInfo, err := f.Stat()
	if err != nil {
		return false
	}
	nowInfo, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !os.SameFile(openInfo, nowInfo) {
		return false
	}
	err = os.Remove(path)
	return err == nil || errors.Is(err, fs.ErrNotExist)
}
