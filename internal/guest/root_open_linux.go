//go:build linux

package guest

import (
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// mkdirAllInRoot creates each missing directory segment of rel inside root by
// walking and retaining O_DIRECTORY|O_NOFOLLOW directory descriptors relative
// to root's pinned directory descriptor, invoking onDir on each pinned segment
// when non-nil.
func mkdirAllInRoot(root *os.Root, rel string, perm fs.FileMode, onDir func(dir *pinnedDir, segRel string, created bool) error) error {
	if rel == "" || rel == "." {
		return nil
	}
	dirF, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open root dir: %w", err)
	}
	defer func() { _ = dirF.Close() }()
	leafFD, err := mkdirAllFromFD(int(dirF.Fd()), rel, perm, onDir)
	if err != nil {
		return err
	}
	if err := unix.Close(leafFD); err != nil {
		return fmt.Errorf("close dir %s: %w", rel, err)
	}
	return nil
}
