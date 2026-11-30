//go:build !unix

package egress

import (
	"context"
	"fmt"
)

func withAuthFileLock(ctx context.Context, lockPath string, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("egress oauth: lock %s: %w", lockPath, err)
	}
	return fn()
}
