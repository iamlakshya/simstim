//go:build unix

package mutagen

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ownerOf returns the owning UID of fi, or -1 if unavailable. Tests override
// it to simulate directories owned by another local user.
var ownerOf = func(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// ensurePrivateDir ensures dir exists as a real (non-symlink) directory owned
// by the current user with mode 0700. When dir already exists (for example in
// shared /tmp fallback paths), symlinks, non-directories, foreign owners and
// wider permissions are refused.
func ensurePrivateDir(dir string) error {
	clean := filepath.Clean(dir)
	parent := filepath.Dir(clean)
	if parent != clean && parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("create parent dir %s: %w", parent, err)
		}
	}
	if err := os.Mkdir(clean, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create private dir %s: %w", clean, err)
	}
	return verifyPrivateDir(clean)
}

func verifyPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect Mutagen dir %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("Mutagen dir %s is not a real directory", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("Mutagen dir %s has mode %04o, want 0700", dir, fi.Mode().Perm())
	}
	if ownerOf(fi) != os.Getuid() {
		return fmt.Errorf("Mutagen dir %s is not owned by the current user", dir)
	}
	return nil
}
