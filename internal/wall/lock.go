package wall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/filelock"
)

// LockFile acquires a cross-process advisory file lock on path (shared or
// exclusive), creating parent directories with mode 0700 and polling until ctx
// expires. The returned function releases the lock and closes the descriptor.
func LockFile(ctx context.Context, path string, exclusive bool) (func(), error) {
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock folder %s: %w. Try: check permissions and free space under %s", dir, err, dir)
	}
	unlock, err := filelock.LockUntil(ctx, cleanPath, exclusive)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("timed out waiting for lock %s: %w. Try: check whether another %s process is stuck and retry", path, err, brand.HostBinary)
		}
		return nil, fmt.Errorf("lock %s: %w. Try: check filesystem locking support and permissions under %s", path, err, dir)
	}
	return unlock, nil
}
