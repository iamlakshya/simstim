package host

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

// placeLockWait is how long lockPlace waits for place.lock before returning
// busy. Tests shorten it.
var placeLockWait = 5 * time.Second

// lockPlace acquires an exclusive flock on paths.PlaceLock(), waiting up to
// placeLockWait before returning a busy error (isolation spec 14.10.2, 14.12).
func lockPlace() (unlock func(), err error) {
	return lockPlaceContext(context.Background())
}

func lockPlaceContext(ctx context.Context) (unlock func(), err error) {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return nil, err
	}
	return acquireFlockWithContext(ctx, paths.PlaceLock(), true, placeLockWait,
		"this host is busy with another start or purge")
}
