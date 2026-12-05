//go:build unix

package sshconfig

import (
	"os"
	"syscall"
)

func openRegularNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:wrapcheck // callers inspect os.ErrNotExist and wrap with path
}
