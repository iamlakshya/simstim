//go:build !linux

package wall

import (
	"context"
	"errors"
)

// FreezeProcessTree is unsupported on non-Linux hosts.
func FreezeProcessTree(context.Context, int) ([]int, error) {
	return nil, errors.New("process-tree freeze requires Linux")
}

// ThawProcessTree is a no-op on non-Linux hosts.
func ThawProcessTree(int, []int) error { return nil }
