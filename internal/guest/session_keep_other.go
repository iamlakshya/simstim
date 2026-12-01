//go:build !unix

package guest

import "os"

func openRootReadOnlyNoFollow(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}
