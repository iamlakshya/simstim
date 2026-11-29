//go:build !unix

package client

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"time"
)

func runTokenLoginPlatform(ctx context.Context, argv []string, in io.Reader, filter *TokenStreamFilter) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = in
	lim := &limitWriter{w: filter, n: maxTokenLoginOutput}
	cmd.Stdout = lim
	cmd.Stderr = lim
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s: %w", argv[0], err)
	}
	return nil
}
