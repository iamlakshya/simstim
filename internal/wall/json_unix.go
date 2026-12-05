//go:build unix

package wall

import (
	"os"
	"syscall"
)

func openRootReadNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:wrapcheck // ReadJSON wraps with file name and hint
}
