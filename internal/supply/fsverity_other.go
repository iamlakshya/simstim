//go:build !linux

package supply

import (
	"fmt"
	"os"
	"path/filepath"
)

// EnableFSVerity sets finalMode on path and reports ErrFSVerityUnsupported on
// non-Linux platforms.
func EnableFSVerity(path string, finalMode os.FileMode) (bool, error) {
	if finalMode != 0 {
		if err := os.Chmod(filepath.Clean(path), finalMode); err != nil {
			return false, fmt.Errorf("supply: set mode %04o on %s: %w", finalMode, path, err)
		}
	}
	return false, ErrFSVerityUnsupported
}

// MeasureFSVerity always returns ErrNoFSVerity on non-Linux platforms.
func MeasureFSVerity(*os.File) (string, error) {
	return "", ErrNoFSVerity
}
