package guest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/sandbox"
)

const maxKeepFileSize = 32 << 20 // 32 MiB per kept file

var keepSidecars = []string{"", "-wal", "-shm", "-journal"}

func guestHomeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/home/agent"
}

func (r *runner) keepHomeDir() string {
	r.mu.Lock()
	h := r.guestHome
	r.mu.Unlock()
	if h != "" {
		return h
	}
	return guestHomeDir()
}

// restoreKeepFiles copies the runner's configured [sandbox] keep files from
// <runDir>/keep into the guest home folder without following symlinks (spec 6.11).
func (r *runner) restoreKeepFiles() error {
	r.mu.Lock()
	files := append([]string(nil), r.keepFiles...)
	r.mu.Unlock()
	return r.restoreKeepFileList(files)
}

func (r *runner) restoreKeepFileList(files []string) error {
	if len(files) == 0 {
		return nil
	}
	keepDir := filepath.Join(r.runDir, "keep")
	srcRoot, err := os.OpenRoot(keepDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		r.markKeepRestoreFailed(true)
		return fmt.Errorf("open keep dir %s: %w", keepDir, err)
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(r.keepHomeDir())
	if err != nil {
		r.markKeepRestoreFailed(true)
		return fmt.Errorf("open guest home for keep restore: %w", err)
	}
	defer dstRoot.Close()

	var errs []error
	for _, rel := range files {
		clean, err := sandbox.CheckKeepPath(rel)
		if err != nil {
			continue
		}
		for _, suffix := range keepSidecars {
			if err := copyRegularUnderRoots(srcRoot, dstRoot, clean+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		r.markKeepRestoreFailed(true)
		return errors.Join(errs...)
	}
	r.markKeepRestoreFailed(false)
	return nil
}

func (r *runner) markKeepRestoreFailed(failed bool) {
	r.mu.Lock()
	r.keepRestoreFailed = failed
	r.mu.Unlock()
}

// saveKeepFiles persists named [sandbox] keep files from the guest home folder
// back into <runDir>/keep atomically on clean sandbox stop without following
// symlinks. Persisted files and SQLite sidecars whose source no longer exists
// in guest home are removed so stale sidecars cannot corrupt restored state.
// If restoring kept files failed during startup, existing persisted copies are
// preserved untouched so a transient restore error cannot become data loss.
func (r *runner) saveKeepFiles() error {
	r.mu.Lock()
	restoreFailed := r.keepRestoreFailed
	files := append([]string(nil), r.keepFiles...)
	r.mu.Unlock()
	if restoreFailed || len(files) == 0 {
		return nil
	}
	keepDir := filepath.Join(r.runDir, "keep")
	if _, err := os.Stat(keepDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat keep dir %s: %w", keepDir, err)
	}
	srcRoot, err := os.OpenRoot(r.keepHomeDir())
	if err != nil {
		return fmt.Errorf("open guest home for keep save: %w", err)
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(keepDir)
	if err != nil {
		return fmt.Errorf("open keep dir: %w", err)
	}
	defer dstRoot.Close()

	var errs []error
	for _, rel := range files {
		clean, err := sandbox.CheckKeepPath(rel)
		if err != nil {
			continue
		}
		for _, suffix := range keepSidecars {
			target := clean + suffix
			if err := copyRegularUnderRoots(srcRoot, dstRoot, target); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if rerr := removeRegularUnderRoot(dstRoot, target); rerr != nil {
						errs = append(errs, rerr)
					}
					continue
				}
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func copyRegularUnderRoots(srcRoot, dstRoot *os.Root, rel string) error {
	src, fi, err := openRootRegularNoFollow(srcRoot, rel)
	if err != nil {
		return fmt.Errorf("open kept file %s: %w", rel, err)
	}
	defer src.Close()
	if fi.Size() > maxKeepFileSize {
		return fmt.Errorf("kept file %s exceeds %d bytes", rel, maxKeepFileSize)
	}

	parent := path.Dir(rel)
	if parent != "." && parent != "" {
		if err := mkdirAllRoot(dstRoot, parent); err != nil {
			return err
		}
	}
	// Refuse overwriting a symlink or directory at the destination.
	if dfi, err := dstRoot.Lstat(rel); err == nil && !dfi.Mode().IsRegular() {
		return fmt.Errorf("destination %s is not a regular file", rel)
	}

	tmpRel, dst, err := createRootTempFile(dstRoot, parent, "."+path.Base(rel)+".keep-tmp-", os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temp kept file for %s: %w", rel, err)
	}
	committed := false
	defer func() {
		_ = dst.Close()
		if !committed {
			_ = dstRoot.Remove(tmpRel)
		}
	}()

	n, copyErr := io.Copy(dst, io.LimitReader(src, maxKeepFileSize+1))
	if copyErr != nil {
		return fmt.Errorf("copy kept file %s: %w", rel, copyErr)
	}
	if n > maxKeepFileSize {
		return fmt.Errorf("kept file %s exceeds %d bytes", rel, maxKeepFileSize)
	}
	if err := dst.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod kept file %s: %w", rel, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("close kept file %s: %w", rel, err)
	}
	if err := dstRoot.Rename(tmpRel, rel); err != nil {
		return fmt.Errorf("rename kept file %s: %w", rel, err)
	}
	committed = true
	return nil
}

func removeRegularUnderRoot(root *os.Root, rel string) error {
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat stale kept file %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale kept file %s: %w", rel, err)
	}
	return nil
}

func mkdirAllRoot(root *os.Root, dir string) error {
	parts := strings.Split(path.Clean(dir), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		if fi, err := root.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("parent %s is not a directory", cur)
			}
			continue
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("mkdir %s: %w", cur, err)
		}
	}
	return nil
}
