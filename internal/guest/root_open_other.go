//go:build !unix

package guest

import (
	"fmt"
	"io/fs"
	"os"
)

func openRootRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return nil, nil, err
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
			return nil, nil, fmt.Errorf("stat parent %s: %w", cur, lerr)
		}
		if !fi.IsDir() {
			return nil, nil, fmt.Errorf("parent %s is not a directory", cur)
		}
	}
	lfi, err := root.Lstat(rel)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s: %w", rel, errNotRegularFile)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", rel, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s: %w", rel, errNotRegularFile)
	}
	return f, fi, nil
}

func chownRootDirNoFollow(root *os.Root, rel string, _, _ int) error {
	fi, err := root.Lstat(rel)
	if err != nil {
		return fmt.Errorf("stat dir %s: %w", rel, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", rel)
	}
	return nil
}
