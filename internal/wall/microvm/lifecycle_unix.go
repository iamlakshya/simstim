//go:build unix

package microvm

import (
	"errors"
	"syscall"
)

func isConnRefusedErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isConnResetErr(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
