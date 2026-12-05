//go:build !unix

package digest

import (
	"fmt"
	"os"
	"path/filepath"
)

func openRegularFile(path string) (*os.File, int64, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, 0, fmt.Errorf("supply: open %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("supply: stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("supply: %s is not a regular file. Try: replace it with a regular file and retry", path)
	}
	return f, fi.Size(), nil
}
