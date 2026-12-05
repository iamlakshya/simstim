//go:build unix

package egress

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/paths"
)

const authFileLockPollInterval = 25 * time.Millisecond

// withAuthFileLock serialises host auth-file check/refresh/write-back across
// concurrent sessions on the same host so rotating refresh tokens never race.
// Lock acquisition uses non-blocking flock polling so ctx cancellation and
// deadlines interrupt a stalled holder promptly.
func withAuthFileLock(ctx context.Context, lockPath string, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("egress oauth: lock %s: %w", lockPath, err)
	}
	if lockPath == "" {
		return fn()
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(lockPath)); err != nil {
		return fmt.Errorf("egress oauth: create lock directory: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("egress oauth: open lock file: %w", err)
	}
	defer func() { _ = f.Close() }()

	fd := int(f.Fd())
	if err := acquireAuthFileFlock(ctx, fd, lockPath); err != nil {
		return err
	}
	defer func() { _ = unix.Flock(fd, unix.LOCK_UN) }()
	return fn()
}

func acquireAuthFileFlock(ctx context.Context, fd int, lockPath string) error {
	var ticker *time.Ticker
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			if cerr := ctx.Err(); cerr != nil {
				return fmt.Errorf("egress oauth: lock %s: %w", lockPath, cerr)
			}
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("egress oauth: lock %s: %w", lockPath, err)
		}
		if ticker == nil {
			ticker = time.NewTicker(authFileLockPollInterval)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("egress oauth: lock %s: %w", lockPath, ctx.Err())
		case <-ticker.C:
		}
	}
}
