package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	sparseChunkBytes = 512 << 10 // 512 KiB chunks for sparse copy & progress ticks
	zeroScanBlock    = 64 << 10  // 64 KiB block size for fallback zero-hole detection
)

// CloneOrSparseCopyFile copies a single regular file from srcPath to dstPath,
// using FICLONE reflink where the filesystem supports it and falling back to a
// sparse-preserving copy otherwise (docs/research/reuse.md section 10).
// onProgress, when non-nil, is invoked periodically and aborts the copy (deleting
// dstPath) if it returns a non-nil error.
func CloneOrSparseCopyFile(srcPath, dstPath string, mode fs.FileMode, onProgress func() error) error {
	srcDir, srcBase := filepath.Dir(srcPath), filepath.Base(srcPath)
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return fmt.Errorf("open source folder %s: %w", srcDir, err)
	}
	defer srcRoot.Close()

	st, err := srcRoot.Lstat(srcBase)
	if err != nil {
		return fmt.Errorf("stat source file %s: %w", srcPath, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("source %s is not a regular file", srcPath)
	}
	if mode == 0 {
		mode = st.Mode().Perm()
	}

	if err := paths.EnsurePrivateDir(filepath.Dir(dstPath)); err != nil {
		return err
	}
	dstRoot, err := os.OpenRoot(filepath.Dir(dstPath))
	if err != nil {
		return fmt.Errorf("open destination folder %s: %w", filepath.Dir(dstPath), err)
	}
	defer dstRoot.Close()

	return cloneFileBetweenRoots(srcRoot, dstRoot, srcBase, filepath.Base(dstPath), st, mode, onProgress)
}

func cloneFileBetweenRoots(srcRoot, dstRoot *os.Root, srcRel, dstRel string, st fs.FileInfo, mode fs.FileMode, onProgress func() error) error {
	src, err := srcRoot.OpenFile(srcRel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcRel, err)
	}
	defer src.Close()
	nowSt, err := src.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcRel, err)
	}
	if !nowSt.Mode().IsRegular() || !os.SameFile(st, nowSt) {
		return fmt.Errorf("source file %s changed during copy", srcRel)
	}

	dst, err := dstRoot.OpenFile(dstRel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", dstRel, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = dst.Close()
			_ = dstRoot.Remove(dstRel)
		}
	}()

	if onProgress != nil {
		if err := onProgress(); err != nil {
			return err
		}
	}

	cloned, err := reflinkFile(dst, src)
	if err != nil {
		return fmt.Errorf("clone %s: %w", srcRel, err)
	}
	if !cloned {
		usedExtents, serr := copySparseExtents(dst, src, nowSt.Size(), onProgress)
		if serr != nil {
			return fmt.Errorf("copy %s: %w", srcRel, serr)
		}
		if !usedExtents {
			if err := copySparseFallback(dst, src, nowSt.Size(), onProgress); err != nil {
				return fmt.Errorf("copy %s: %w", srcRel, err)
			}
		}
	} else if onProgress != nil {
		if err := onProgress(); err != nil {
			return err
		}
	}

	if err := dst.Chmod(mode.Perm()); err != nil {
		return fmt.Errorf("chmod %s: %w", dstRel, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dstRel, err)
	}
	cleanup = false
	_ = dstRoot.Chtimes(dstRel, time.Time{}, nowSt.ModTime())
	return nil
}

func copySparseFallback(dst, src *os.File, size int64, onProgress func() error) error {
	if size <= 0 {
		return nil
	}
	if err := dst.Truncate(size); err != nil {
		return fmt.Errorf("truncate destination: %w", err)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek source: %w", err)
	}
	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek destination: %w", err)
	}
	buf := make([]byte, zeroScanBlock)
	var offset int64
	var sinceTick int64
	for offset < size {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			chunk := buf[:nr]
			if !allZeroBytes(chunk) {
				if _, err := dst.WriteAt(chunk, offset); err != nil {
					return fmt.Errorf("write sparse chunk: %w", err)
				}
			}
			offset += int64(nr)
			sinceTick += int64(nr)
			if onProgress != nil && sinceTick >= sparseChunkBytes {
				sinceTick = 0
				if err := onProgress(); err != nil {
					return err
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return fmt.Errorf("read source: %w", rerr)
		}
	}
	return nil
}

func allZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// CloneDirTree copies a directory tree from srcDir into dstDir strictly through
// os.Root, cloning regular files with FICLONE (or sparse fallback), preserving
// symlink targets verbatim without following them, and skipping special files
// such as sockets, FIFOs and devices.
func CloneDirTree(srcDir, dstDir string, onProgress func() error) error {
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return fmt.Errorf("open source tree %s: %w", srcDir, err)
	}
	defer srcRoot.Close()

	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return fmt.Errorf("create destination tree %s: %w", dstDir, err)
	}
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return fmt.Errorf("open destination tree %s: %w", dstDir, err)
	}
	defer dstRoot.Close()

	return cloneDirWalk(srcRoot, dstRoot, "", onProgress)
}

func cloneDirWalk(srcRoot, dstRoot *os.Root, rel string, onProgress func() error) error {
	dir := "."
	if rel != "" {
		dir = rel
	}
	entries, err := fs.ReadDir(srcRoot.FS(), dir)
	if err != nil {
		return fmt.Errorf("read folder %s: %w", dir, err)
	}
	for _, e := range entries {
		if onProgress != nil {
			if err := onProgress(); err != nil {
				return err
			}
		}
		child := e.Name()
		if rel != "" {
			child = rel + "/" + e.Name()
		}
		if err := cloneDirEntry(srcRoot, dstRoot, child, onProgress); err != nil {
			return err
		}
	}
	return nil
}

func cloneDirEntry(srcRoot, dstRoot *os.Root, child string, onProgress func() error) error {
	fi, err := srcRoot.Lstat(child)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", child, err)
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		target, err := srcRoot.Readlink(child)
		if err != nil {
			return fmt.Errorf("readlink %s: %w", child, err)
		}
		_ = dstRoot.Remove(child)
		if err := dstRoot.Symlink(target, child); err != nil {
			return fmt.Errorf("symlink %s: %w", child, err)
		}
	case fi.IsDir():
		if err := dstRoot.Mkdir(child, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("mkdir %s: %w", child, err)
		}
		if err := cloneDirWalk(srcRoot, dstRoot, child, onProgress); err != nil {
			return err
		}
		// Keep owner rwx on copied directories so the child session and
		// later cleanup can always modify or remove them.
		perm := fi.Mode().Perm() | 0o700
		_ = dstRoot.Chmod(child, perm)
		_ = dstRoot.Chtimes(child, time.Time{}, fi.ModTime())
	case fi.Mode().IsRegular():
		return cloneFileBetweenRoots(srcRoot, dstRoot, child, child, fi, fi.Mode().Perm(), onProgress)
	default:
		// Never copy Unix sockets, FIFOs or device nodes.
	}
	return nil
}

// CopyForkSessionData copies the persistent files of parent's sandbox (the
// session disk for microvms, or workspace, state, caches and mirrored home
// settings for process/gvisor/plain walls) into childID's session directory.
// It never copies sockets, logs, audit files or manifests.
func CopyForkSessionData(parent *Manifest, childID string, onProgress func() error) error {
	return CopyForkSessionDataContext(context.Background(), parent, childID, onProgress)
}

// CopyForkSessionDataContext is like CopyForkSessionData, cancelling local
// copies and launcher disk copies when ctx expires.
func CopyForkSessionDataContext(ctx context.Context, parent *Manifest, childID string, onProgress func() error) error {
	if parent == nil {
		return errors.New("missing parent manifest")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	progress := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if onProgress != nil {
			return onProgress()
		}
		return nil
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(childID)); err != nil {
		return err
	}
	if isMicroVM(parent) {
		if parent.Wall != nil && parent.Wall.OwnAccount {
			cctx, ccancel := context.WithTimeout(ctx, 2*time.Minute)
			err := LauncherCopy(cctx, parent.ID, childID)
			ccancel()
			if err != nil {
				return fmt.Errorf("copy slot microvm session disk: %w", err)
			}
		} else if err := copyOptionalForkDisk(parent.ID, childID, progress); err != nil {
			return err
		}
	} else {
		if err := copyForkNonMicroVMDirs(parent, childID, progress); err != nil {
			return err
		}
	}
	return copyOptionalDirTree(mirrorHomeDir(parent.ID), mirrorHomeDir(childID), "mirrored settings", progress)
}

func copyOptionalForkDisk(parentID, childID string, onProgress func() error) error {
	srcDisk := paths.SessionDisk(parentID)
	if _, err := os.Stat(srcDisk); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat microvm session disk: %w", err)
	}
	if err := CloneOrSparseCopyFile(srcDisk, paths.SessionDisk(childID), 0o600, onProgress); err != nil {
		return fmt.Errorf("copy microvm session disk: %w", err)
	}
	return nil
}

func copyForkNonMicroVMDirs(parent *Manifest, childID string, onProgress func() error) error {
	parentWorkBase := paths.WorkDir(parent.ID)
	childWorkBase := paths.WorkDir(childID)
	srcWork := parent.HostDir()
	workSrc := parentWorkBase
	if srcWork != "" && !isPathWithin(srcWork, parentWorkBase) {
		workSrc = srcWork
	}
	if err := copyOptionalDirTree(workSrc, childWorkBase, "workspace", onProgress); err != nil {
		return err
	}
	if err := copyOptionalDirTree(paths.SessionStateDir(parent.ID), paths.SessionStateDir(childID), "session state", onProgress); err != nil {
		return err
	}
	return copyOptionalDirTree(paths.SessionCachesDir(parent.ID), paths.SessionCachesDir(childID), "session caches", onProgress)
}

func copyOptionalDirTree(src, dst, label string, onProgress func() error) error {
	fi, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", label, err)
	}
	if !fi.IsDir() {
		return nil
	}
	if err := CloneDirTree(src, dst, onProgress); err != nil {
		return fmt.Errorf("copy %s: %w", label, err)
	}
	return nil
}

func isPathWithin(p, base string) bool {
	if p == "" || base == "" {
		return false
	}
	cp, cb := filepath.Clean(p), filepath.Clean(base)
	return cp == cb || strings.HasPrefix(cp, cb+string(filepath.Separator))
}

func rewriteSessionSubpath(p, parentBase, childBase string) string {
	if !isPathWithin(p, parentBase) {
		return p
	}
	cp, cb := filepath.Clean(p), filepath.Clean(parentBase)
	if cp == cb {
		return filepath.Clean(childBase)
	}
	return filepath.Join(childBase, cp[len(cb)+1:])
}
