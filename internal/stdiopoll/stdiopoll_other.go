//go:build !unix

package stdiopoll

import "os"

// Promote returns f unchanged on non-Unix platforms.
func Promote(f *os.File, _ bool) (*os.File, func() error, error) {
	return f, nil, nil
}
