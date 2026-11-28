//go:build !unix

package chv

import (
	"context"
	"fmt"
	"sync"

	"github.com/iamlakshya/simstim/internal/brand"
)

var fallbackToolsLocks sync.Map

func lockToolsFile(ctx context.Context, path string, _ bool) (func(), error) {
	v, _ := fallbackToolsLocks.LoadOrStore(path, make(chan struct{}, 1))
	sem := v.(chan struct{})
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("timed out waiting for microvm tools image build lock %s: %w. Try: check whether another %s process is stuck and retry", path, ctx.Err(), brand.HostBinary)
	}
}
