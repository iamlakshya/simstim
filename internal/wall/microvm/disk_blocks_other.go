//go:build !unix

package microvm

import (
	"fmt"
	"os"
)

// SessionDiskAllocatedBytes falls back to apparent file size on non-Unix systems.
func SessionDiskAllocatedBytes(path string) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("stat session disk %s: %w", path, err)
	}
	return fi.Size(), nil
}
