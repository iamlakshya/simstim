//go:build linux

package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func mkdirAllNewForAgent(absDir string, perm fs.FileMode, dropPrivs bool) error {
	clean := filepath.Clean(absDir)
	parts := strings.Split(filepath.ToSlash(clean), "/")
	cur := "/"
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		err := os.Mkdir(cur, perm)
		if err == nil {
			if dropPrivs {
				seedChownPathHook(cur)
			}
			continue
		}
		if errors.Is(err, fs.ErrExist) {
			if fi, serr := os.Stat(cur); serr == nil && fi.IsDir() {
				continue
			}
		}
		return fmt.Errorf("mkdir %s: %w", cur, err)
	}
	return nil
}

func copyGuestUntracked(ctx context.Context, stageRoot *os.Root, stageRel, destDir string, dropPrivs bool) error {
	clean := path.Clean(stageRel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("invalid untracked stage path %q", stageRel)
	}
	dstRoot, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open seed dest %s: %w", destDir, err)
	}
	defer dstRoot.Close()
	if err := copyGuestTree(ctx, stageRoot, clean, dstRoot, ""); err != nil {
		return err
	}
	if dropPrivs {
		chownPathForAgent(destDir, "")
	}
	return nil
}

func copyGuestTree(ctx context.Context, srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("copy staged untracked %s: %w", srcRel, err)
	}
	entries, err := fs.ReadDir(srcRoot.FS(), srcRel)
	if err != nil {
		return fmt.Errorf("read staged untracked %s: %w", srcRel, err)
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("copy staged untracked %s: %w", srcRel, err)
		}
		name := e.Name()
		if strings.EqualFold(name, ".git") {
			continue
		}
		childSrc := srcRel + "/" + name
		childDst := name
		if dstRel != "" {
			childDst = dstRel + "/" + name
		}
		fi, err := srcRoot.Lstat(childSrc)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if fi.IsDir() {
			if err := mkdirAllRoot(dstRoot, childDst); err != nil {
				return fmt.Errorf("mkdir %s: %w", childDst, err)
			}
			if err := copyGuestTree(ctx, srcRoot, childSrc, dstRoot, childDst); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if err := copyGuestFile(ctx, srcRoot, childSrc, dstRoot, childDst, fi.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func copyGuestFile(ctx context.Context, srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, perm fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("copy staged %s: %w", srcRel, err)
	}
	if perm == 0 {
		perm = 0o600
	}
	in, _, err := openRootRegularNoFollow(srcRoot, srcRel)
	if err != nil {
		return fmt.Errorf("open staged %s: %w", srcRel, err)
	}
	defer in.Close()

	parent := path.Dir(dstRel)
	if parent != "." && parent != "" {
		if err := mkdirAllRoot(dstRoot, parent); err != nil {
			return fmt.Errorf("mkdir %s: %w", parent, err)
		}
	}
	// Refuse overwriting a symlink or non-regular destination planted by tracked
	// repository content (for example a checked-out symlink pointing into .git).
	if dfi, err := dstRoot.Lstat(dstRel); err == nil {
		if dfi.Mode()&fs.ModeSymlink != 0 || !dfi.Mode().IsRegular() {
			return fmt.Errorf("seed destination %s is not a regular file", dstRel)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat seed destination %s: %w", dstRel, err)
	}

	tmpRel, out, err := createRootTempFile(dstRoot, parent, "."+path.Base(dstRel)+".seed-tmp-", os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", dstRel, err)
	}
	committed := false
	defer func() {
		_ = out.Close()
		if !committed {
			_ = dstRoot.Remove(tmpRel)
		}
	}()

	buf := make([]byte, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("copy %s: %w", dstRel, err)
		}
		n, rerr := in.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return fmt.Errorf("write %s: %w", dstRel, werr)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return fmt.Errorf("read staged %s: %w", srcRel, rerr)
		}
	}
	if err := out.Chmod(perm); err != nil {
		return fmt.Errorf("chmod %s: %w", dstRel, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dstRel, err)
	}
	if err := dstRoot.Rename(tmpRel, dstRel); err != nil {
		return fmt.Errorf("install %s: %w", dstRel, err)
	}
	committed = true
	return nil
}

func ensureGuestSeedSubdir(destDir, cwdRel string, dropPrivs bool) error {
	clean := path.Clean(cwdRel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") {
		return nil
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open seed dest: %w", err)
	}
	defer root.Close()

	var cur string
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		err := root.Mkdir(cur, 0o700)
		if err == nil {
			if dropPrivs {
				if cerr := seedChownRootDirHook(root, cur); cerr != nil {
					return cerr
				}
			}
			continue
		}
		if errors.Is(err, fs.ErrExist) {
			fi, lerr := root.Lstat(cur)
			if lerr != nil {
				return fmt.Errorf("stat seed subdir %s: %w", cur, lerr)
			}
			if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("seed subdir %s is not a directory", cur)
			}
			continue
		}
		return fmt.Errorf("create seed subdir %s: %w", cur, err)
	}
	return nil
}

func cleanDirContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", dir, err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("remove %s: %w", e.Name(), err)
		}
	}
	return nil
}
