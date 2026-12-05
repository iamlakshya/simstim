//go:build !linux && !darwin

package pty

import "os"

func open() (*os.File, *os.File, error) {
	return nil, nil, ErrUnsupported
}
