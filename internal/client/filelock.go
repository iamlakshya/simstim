package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/filelock"
)

// errLockBusy says that another holder kept a lock for the whole wait.
var errLockBusy = filelock.ErrBusy

type pathLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	pathLocksMu sync.Mutex
	pathLocks   = map[string]*pathLockEntry{}
)

func lockPath(path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return filelock.Lock(path, wait, exclusive)
}

//nolint:unparam // mirrors lockPath and filelock.LockContext
func lockPathContext(ctx context.Context, path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return filelock.LockContext(ctx, path, wait, exclusive)
}

// acquirePathMutex acquires an in-process per-path mutex before deadline so
// unrelated stores never block one another and concurrent callers on one store
// share a single bounded deadline.
func acquirePathMutex(key string, deadline time.Time) (func(), error) {
	return acquirePathMutexDeadline(nil, nil, key, deadline)
}

// acquirePathMutexContext acquires an in-process per-path mutex before
// deadline while stopping promptly when ctx is cancelled.
func acquirePathMutexContext(ctx context.Context, key string, deadline time.Time) (func(), error) {
	return acquirePathMutexDeadline(ctx.Done(), ctx.Err, key, deadline)
}

func acquirePathMutexDeadline(done <-chan struct{}, checkErr func() error, key string, deadline time.Time) (func(), error) {
	clean := filepath.Clean(key)
	pathLocksMu.Lock()
	e := pathLocks[clean]
	if e == nil {
		e = &pathLockEntry{}
		pathLocks[clean] = e
	}
	e.refs++
	pathLocksMu.Unlock()

	releaseRef := func() {
		pathLocksMu.Lock()
		e.refs--
		if e.refs == 0 && pathLocks[clean] == e {
			delete(pathLocks, clean)
		}
		pathLocksMu.Unlock()
	}

	if err := lockProcessMutexDeadline(done, checkErr, &e.mu, deadline); err != nil {
		releaseRef()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Unlock()
			releaseRef()
		})
	}, nil
}

// lockFileStorePath acquires the per-path in-process mutex and the sibling
// "<path>.lock" advisory file lock under one shared wait deadline, creating
// filepath.Dir(path) first.
func lockFileStorePath(path string, wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	releaseMu, err := acquirePathMutex(path, deadline)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		releaseMu()
		return nil, fmt.Errorf("make %s: %w", dir, err)
	}
	remaining := max(time.Until(deadline), 0)
	releaseFile, err := lockPath(path+".lock", remaining, true)
	if err != nil {
		releaseMu()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			releaseFile()
			releaseMu()
		})
	}, nil
}
