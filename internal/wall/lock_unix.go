//go:build unix

package wall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
)

// LockFile acquires an advisory flock on path (shared or exclusive), polling
// until ctx expires, and returns an unlock function that releases the lock and
// closes the file descriptor.
func LockFile(ctx context.Context, path string, exclusive bool) (func(), error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock folder %s: %w. Try: check permissions and free space under %s", dir, err, dir)
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w. Try: check permissions and free space under %s", path, err, dir)
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	for {
		err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB)
		if err == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w. Try: check filesystem locking support and permissions under %s", path, err, dir)
		}
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("timed out waiting for lock %s: %w. Try: check whether another %s process is stuck and retry", path, err, brand.HostBinary)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("timed out waiting for lock %s: %w. Try: check whether another %s process is stuck and retry", path, ctx.Err(), brand.HostBinary)
		case <-time.After(25 * time.Millisecond):
		}
	}
}
