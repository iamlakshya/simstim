//go:build !unix

package guest

import (
	"fmt"
	"os"
)

func openRootReadOnlyNoFollow(root *os.Root, rel string) (*os.File, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	return f, nil
}
