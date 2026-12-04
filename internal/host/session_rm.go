package host

import (
	"errors"
	"fmt"
	"os"
)

// removeSessionDir deletes a directory tree even when directories inside it
// (including dir itself, such as Go's 0555 module cache or extracted read-only
// agent trees) lack owner write permission, without ever following symlinks
// outside dir.
func removeSessionDir(dir string) error {
	if err := os.RemoveAll(dir); err == nil {
		return nil
	}
	fi, lerr := os.Lstat(dir)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("remove %s: %w", dir, lerr)
	}
	if fi.Mode().IsDir() {
		//nolint:gosec // G302: restore owner rwx on non-symlink directory before traversal and removal
		_ = os.Chmod(dir, 0o700)
		if root, rerr := os.OpenRoot(dir); rerr == nil {
			makeWritableDirsInRoot(root, ".")
			_ = root.Close()
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	return nil
}

func makeWritableDirsInRoot(root *os.Root, rel string) {
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	entries, rerr := f.ReadDir(-1)
	_ = f.Close()
	if rerr != nil {
		return
	}
	for _, de := range entries {
		child := de.Name()
		if rel != "." {
			child = rel + "/" + de.Name()
		}
		fi, serr := root.Lstat(child)
		if serr != nil || !fi.Mode().IsDir() {
			continue
		}
		_ = root.Chmod(child, 0o700)
		makeWritableDirsInRoot(root, child)
	}
}
