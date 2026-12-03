package client

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/filelock"
)

// errLockBusy says that another holder kept a lock for the whole wait.
var errLockBusy = filelock.ErrBusy

func lockPath(path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return filelock.Lock(path, wait, exclusive)
}

//nolint:unparam // mirrors lockPath and filelock.LockContext
func lockPathContext(ctx context.Context, path string, wait time.Duration, exclusive bool) (unlock func(), err error) {
	return filelock.LockContext(ctx, path, wait, exclusive)
}
