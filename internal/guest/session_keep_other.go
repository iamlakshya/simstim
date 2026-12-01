//go:build !unix

package guest

import (
	"errors"
	"fmt"
	"os"
)

func openRootReadOnlyNoFollow(root *os.Root, rel string) (*os.File, error) {
	parts, err := splitKeepRelParts(rel)
	if err != nil {
		return nil, err
	}
	cur := ""
	for _, part := range parts[:len(parts)-1] {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		fi, lerr := root.Lstat(cur)
		if lerr != nil {
			return nil, fmt.Errorf("stat keep parent %s: %w", cur, lerr)
		}
		if !fi.IsDir() {
			return nil, errors.New("keep parent is not a directory")
		}
	}
	lfi, err := root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("kept file %s is not a regular file", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	return f, nil
}
