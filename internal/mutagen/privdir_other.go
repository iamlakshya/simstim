//go:build !unix

package mutagen

import (
	"fmt"
	"os"
	"path/filepath"
)

func ensurePrivateDir(dir string) error {
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return fmt.Errorf("create Mutagen dir %s: %w", clean, err)
	}
	return nil
}
