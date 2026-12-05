//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package pty

import (
	"os"
	"os/exec"
)

// StartWithSize is unsupported on this platform.
func StartWithSize(*exec.Cmd, *Winsize) (*os.File, error) {
	return nil, ErrUnsupported
}

// Setsize is unsupported on this platform.
func Setsize(*os.File, *Winsize) error {
	return ErrUnsupported
}

// GetsizeFull is unsupported on this platform.
func GetsizeFull(*os.File) (*Winsize, error) {
	return nil, ErrUnsupported
}
