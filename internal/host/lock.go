package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func isProtoErrorCode(err error, code string) bool {
	var pe *proto.Error
	return errors.As(err, &pe) && pe != nil && pe.Code == code
}

// lockFile is the file in a session's folder that its lock holds.
const lockFile = "op.lock"

// renameWait is how long a rename waits for op.lock before saying the
// session is busy.
const renameWait = 5 * time.Second

// errLockBusy is returned by flockPathWait when the lock stayed held until the
// caller's timeout expired.
var errLockBusy = errors.New("lock busy")

// LockSession takes the exclusive per-session operation lock without waiting.
func LockSession(id string) (unlock func(), err error) {
	return lockSession(id)
}

// LockSessionWait takes the exclusive per-session operation lock, waiting up
// to d if another operation holds it.
func LockSessionWait(id string, d time.Duration) (unlock func(), err error) {
	return lockSessionWait(id, d)
}

// lockSession takes the lock of session id, so that a resume, a restore,
// a rename and a delete of the same session never run at once. Each would
// stop or start the session's holder, or change what a delete checks. The
// bridge serves each request on a goroutine of its own. Each client also
// has its own bridge. So the lock is a file that all of them share. A
// session that something else holds is busy: lockSession does not wait,
// and the caller says so. The unlock function lets the lock go.
func lockSession(id string) (unlock func(), err error) {
	return lockSessionWait(id, 0)
}

// lockSessionWait is lockSession, and waits up to d for a lock that
// something else holds. A rename waits briefly so it serialises cleanly
// with a delete or a quick start.
func lockSessionWait(id string, d time.Duration) (unlock func(), err error) {
	if !validID(id) {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	lockPath := filepath.Join(paths.SessionDir(id), lockFile)
	unlock, err = flockPathWait(context.Background(), lockPath, d, 20*time.Millisecond, true)
	if err == nil {
		return unlock, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if errors.Is(err, errLockBusy) {
		return nil, UserError("busy", "session "+id+" is busy: a resume, a restore, a rename or a delete of it runs",
			"Wait until it ends, then try again.")
	}
	return nil, fmt.Errorf("lock session %s: %w", id, err)
}

// flockPathWait acquires an exclusive non-blocking flock on lockPath, polling
// until wait elapses or ctx is cancelled. When verifyInode is true, it checks
// os.SameFile between the locked descriptor and lockPath so a concurrent delete
// and recreate cannot let two callers hold locks on different inodes.
func flockPathWait(ctx context.Context, lockPath string, wait, poll time.Duration, verifyInode bool) (func(), error) {
	if poll <= 0 {
		poll = 20 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for {
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
		}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			if verifyInode {
				fstat, ferr := f.Stat()
				pstat, perr := os.Stat(lockPath)
				if ferr != nil || perr != nil {
					_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
					_ = f.Close()
					if errors.Is(perr, os.ErrNotExist) {
						return nil, os.ErrNotExist
					}
					if ferr != nil {
						return nil, fmt.Errorf("stat locked fd %s: %w", lockPath, ferr)
					}
					return nil, fmt.Errorf("stat lock path %s: %w", lockPath, perr)
				}
				if !os.SameFile(fstat, pstat) {
					// The file was unlinked and recreated while we waited;
					// release the stale inode and retry on the new path.
					_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
					_ = f.Close()
					continue
				}
			}
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = f.Close()
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("flock %s: %w", lockPath, err)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if wait <= 0 || !time.Now().Before(deadline) {
			return nil, errLockBusy
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
