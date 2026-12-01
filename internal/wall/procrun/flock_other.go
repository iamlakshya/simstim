//go:build !unix

package procrun

import "context"

// LockFile is a no-op stub on non-Unix platforms.
func LockFile(context.Context, string, bool) (func(), error) {
	return func() {}, nil
}
