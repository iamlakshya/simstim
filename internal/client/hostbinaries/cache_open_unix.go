//go:build unix

package hostbinaries

import (
	"fmt"
	"os"
	"syscall"
)

// openRootReadNoBlock opens leaf under root with O_NONBLOCK so a FIFO in the
// cache directory never hangs openat before the caller verifies IsRegular().
func openRootReadNoBlock(root *os.Root, leaf string) (*os.File, error) {
	f, err := root.OpenFile(leaf, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open cached file %s: %w", leaf, err)
	}
	return f, nil
}
