//go:build !unix

package sandbox

import (
	"fmt"
	"os"
)

func openRepoFile(root *os.Root, rel string) (*os.File, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	return f, nil
}
