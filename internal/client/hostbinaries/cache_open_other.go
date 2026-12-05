//go:build !unix

package hostbinaries

import (
	"fmt"
	"os"
)

func openRootReadNoBlock(root *os.Root, leaf string) (*os.File, error) {
	f, err := root.Open(leaf)
	if err != nil {
		return nil, fmt.Errorf("open cached file %s: %w", leaf, err)
	}
	return f, nil
}
