//go:build !unix

package image

import (
	"fmt"
	"os"
)

func openLockFileReadOnly(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, nil
}
