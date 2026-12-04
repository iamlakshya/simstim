//go:build !unix

package stdiopoll

import "os"

// Promote returns f unchanged on non-Unix platforms.
func Promote(f *os.File, _ bool) (*os.File, bool, error) {
	return f, false, nil
}
