// Package filelock provides bounded, cross-process advisory file locks for
// client, image, and cache files written by more than one process.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrBusy reports that another process kept the lock for the full wait.
var ErrBusy = errors.New("another process holds the lock")

// Lock takes an advisory lock on path, creating it with mode 0600 when missing.
// When exclusive is false, other shared holders may hold it concurrently.
func Lock(path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return lockWithDone(nil, nil, path, wait, true, exclusive)
}

// LockContext behaves like Lock and returns early with ctx.Err() if ctx ends.
func LockContext(ctx context.Context, path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return lockWithDone(ctx.Done(), ctx.Err, path, wait, true, exclusive)
}

// LockUntil takes an advisory lock on path and keeps polling until acquired or
// ctx ends, without a separate duration cap beyond ctx.
func LockUntil(ctx context.Context, path string, exclusive bool) (unlock func(), err error) {
	return lockWithDone(ctx.Done(), ctx.Err, path, 0, false, exclusive)
}

func lockWithDone(done <-chan struct{}, checkErr func() error, path string, wait time.Duration, hasDeadline, exclusive bool) (unlock func(), err error) {
	canceled := func() error {
		if checkErr == nil {
			return nil
		}
		return checkErr()
	}
	if err := canceled(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	var deadline time.Time
	if hasDeadline {
		deadline = time.Now().Add(wait)
	}
	for {
		if err := canceled(); err != nil {
			_ = f.Close()
			return nil, err
		}
		ok, err := tryLockFile(f, exclusive)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if ok {
			if err := canceled(); err != nil {
				_ = unlockFile(f)
				_ = f.Close()
				return nil, err
			}
			return func() {
				_ = unlockFile(f)
				_ = f.Close()
			}, nil
		}
		if hasDeadline && (wait <= 0 || time.Now().After(deadline)) {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, ErrBusy)
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-done:
			timer.Stop()
			_ = f.Close()
			return nil, canceled()
		case <-timer.C:
		}
	}
}
