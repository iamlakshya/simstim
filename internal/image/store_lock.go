package image

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/filelock"
)

// imageLockWait bounds how long store/lockfile operations wait for another
// process holding the lock (test hook).
var imageLockWait = 10 * time.Minute

func lockFile(path string, exclusive bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	unlock, err := filelock.Lock(path, imageLockWait, exclusive)
	if err != nil {
		return nil, fmt.Errorf("acquire image lock %s: %w", path, err)
	}
	return unlock, nil
}

func lockFileContext(ctx context.Context, path string, exclusive bool) (func(), error) {
	return lockFileWithWait(ctx, path, imageLockWait, exclusive)
}

func lockFileWithWait(ctx context.Context, path string, wait time.Duration, exclusive bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	unlock, err := filelock.LockContext(ctx, path, wait, exclusive)
	if err != nil {
		return nil, fmt.Errorf("acquire image lock %s: %w", path, err)
	}
	return unlock, nil
}
