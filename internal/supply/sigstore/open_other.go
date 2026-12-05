//go:build !unix

package sigstore

import (
	"fmt"
	"os"
	"path/filepath"
)

func openRegularNonBlock(path string) (*os.File, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, nil
}

func clearNonBlock(*os.File) error { return nil }
