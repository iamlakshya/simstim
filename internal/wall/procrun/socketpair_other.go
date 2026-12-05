//go:build !unix

package procrun

import (
	"errors"
	"os"
)

// SocketpairCLOEXEC is only supported on Unix hosts.
func SocketpairCLOEXEC() (*os.File, *os.File, error) {
	return nil, nil, errors.New("unix socketpair is not supported on this platform. Try: run on a Linux or macOS host")
}
