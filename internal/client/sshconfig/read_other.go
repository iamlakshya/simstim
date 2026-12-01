//go:build !unix

package sshconfig

import "os"

func openRegularNoBlock(path string) (*os.File, error) {
	return os.Open(path) //nolint:wrapcheck // callers inspect os.ErrNotExist and wrap with path
}
