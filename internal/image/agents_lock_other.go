//go:build !unix

package image

import (
	"context"
	"fmt"
	"sync"
	"time"
)

func lockFileContext(ctx context.Context, path string, _ bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	v, _ := fallbackLocks.LoadOrStore(path, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	if mu.TryLock() {
		return mu.Unlock, nil
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("lock %s: %w", path, ctx.Err())
		case <-ticker.C:
			if mu.TryLock() {
				return mu.Unlock, nil
			}
		}
	}
}
