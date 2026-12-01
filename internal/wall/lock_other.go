//go:build !unix

package wall

import (
	"context"
	"fmt"
	"sync"

	"github.com/iamlakshya/simstim/internal/brand"
)

var fallbackFileLocks sync.Map

// LockFile acquires an in-process mutex keyed by path on non-Unix platforms.
func LockFile(ctx context.Context, path string, _ bool) (func(), error) {
	v, _ := fallbackFileLocks.LoadOrStore(path, make(chan struct{}, 1))
	sem := v.(chan struct{})
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("timed out waiting for lock %s: %w. Try: check whether another %s process is stuck and retry", path, ctx.Err(), brand.HostBinary)
	}
}
