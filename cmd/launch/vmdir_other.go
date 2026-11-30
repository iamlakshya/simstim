//go:build !linux

package main

import (
	"fmt"
	"os"
)

func openRootFileNoFollowNonBlock(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	return f, nil
}
