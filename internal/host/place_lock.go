package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/atomicfile"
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

func placeGenPath() string {
	return filepath.Join(paths.StateDir(), "place.gen")
}

// readPlaceGenLocked returns the current admission generation token while
// place.lock is held. Absence of place.gen yields ("", nil).
func readPlaceGenLocked() (string, error) {
	b, err := os.ReadFile(placeGenPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read placement generation: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// bumpPlaceGenLocked advances place.gen under place.lock whenever admission
// reservations change so any cached admitFootprintIndex held by another
// operation (such as Restore) detects external changes on its next lock cycle.
func bumpPlaceGenLocked() (string, error) {
	var seq uint64
	if cur, err := readPlaceGenLocked(); err == nil && cur != "" {
		head, _, _ := strings.Cut(cur, "-")
		if n, perr := strconv.ParseUint(head, 10, 64); perr == nil {
			seq = n
		}
	}
	gen := fmt.Sprintf("%d-%s", seq+1, NewID())
	if err := atomicfile.WriteFile(placeGenPath(), []byte(gen+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write placement generation: %w", err)
	}
	return gen, nil
}
