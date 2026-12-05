//go:build !unix

package wall

import "os"

func openRootReadNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.Open(name) //nolint:wrapcheck // ReadJSON wraps with file name and hint
}
