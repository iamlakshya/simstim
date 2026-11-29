//go:build unix

package sandbox

import (
	"fmt"
	"os"
	"syscall"
)

// openRepoFile opens rel inside root with O_NONBLOCK so a FIFO at rel never
// stalls before Stat checks that it is a regular file.
func openRepoFile(root *os.Root, rel string) (*os.File, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	return f, nil
}
