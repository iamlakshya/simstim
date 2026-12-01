package hostbinaries

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/filelock"
)

const (
	cacheCompleteFile = ".complete"
	cacheLockWait     = 30 * time.Second
)

func cachePaths(cacheDir, version string) (parent, dir, lockPath string) {
	parent = filepath.Join(cacheDir, "helpers")
	dir = filepath.Join(parent, version)
	lockPath = filepath.Join(parent, version+".lock")
	return parent, dir, lockPath
}

func tryLoadCacheLocked(ctx context.Context, dir, lockPath string) (map[string][]byte, bool) {
	if _, err := os.Stat(dir); err != nil {
		return nil, false
	}
	unlock, err := filelock.LockContext(ctx, lockPath, cacheLockWait, false)
	if err != nil {
		return nil, false
	}
	defer unlock()
	files, err := readDir(ctx, dir)
	if err != nil || !hasHostHelper(files) {
		return nil, false
	}
	return files, true
}

func publishCacheDir(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cache helpers: %w", err)
	}
	return cacheHelpers(dir, files)
}

// cacheHelpers stages and atomically publishes a complete helper set inside
// os.OpenRoot(dir), refusing symlinks and writing the .complete manifest last.
func cacheHelpers(dir string, files map[string][]byte) error {
	canonical := make(map[string][]byte, len(files))
	names := make([]string, 0, len(files))
	for name, b := range files {
		leaf, ok := helperLeaf(name)
		if !ok {
			return fmt.Errorf("cache helpers: unexpected file name %q", name)
		}
		if _, dup := canonical[leaf]; dup {
			return fmt.Errorf("cache helpers: duplicate helper %q", leaf)
		}
		canonical[leaf] = b
		names = append(names, leaf)
	}
	if !hasHostHelper(canonical) {
		return errors.New("cache helpers: helper set contains no host helper")
	}
	sort.Strings(names)

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open the helper cache: %w", err)
	}
	defer root.Close()

	// Refuse symlink targets before staging anything.
	for _, leaf := range append(append([]string(nil), names...), cacheCompleteFile) {
		if info, lerr := root.Lstat(leaf); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("cache helpers: refuse to overwrite link %q", leaf)
		}
	}

	var manifest strings.Builder
	for _, leaf := range names {
		b := canonical[leaf]
		if err := writeRootAtomic(root, leaf, b); err != nil {
			return fmt.Errorf("cache helpers: %w", err)
		}
		sum := sha256.Sum256(b)
		manifest.WriteString(hex.EncodeToString(sum[:]))
		manifest.WriteString("  ")
		manifest.WriteString(leaf)
		manifest.WriteByte('\n')
	}
	if err := writeRootAtomic(root, cacheCompleteFile, []byte(manifest.String())); err != nil {
		return fmt.Errorf("cache helpers: %w", err)
	}
	return nil
}

func writeRootAtomic(root *os.Root, leaf string, data []byte) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temp suffix for %s: %w", leaf, err)
	}
	tmpLeaf := ".tmp-" + leaf + "-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmpLeaf, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", leaf, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpLeaf)
		return fmt.Errorf("write %s: %w", leaf, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpLeaf)
		return fmt.Errorf("close %s: %w", leaf, err)
	}
	if err := root.Rename(tmpLeaf, leaf); err != nil {
		_ = root.Remove(tmpLeaf)
		return fmt.Errorf("publish %s: %w", leaf, err)
	}
	return nil
}

func readDir(ctx context.Context, dir string) (map[string][]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open helper cache %s: %w", dir, err)
	}
	defer root.Close()

	mf, err := root.Open(cacheCompleteFile)
	if err != nil {
		return nil, fmt.Errorf("read helper cache marker: %w", err)
	}
	manifestBytes, merr := readBounded(ctx, mf, maxChecksumsBytes)
	_ = mf.Close()
	if merr != nil {
		return nil, fmt.Errorf("read helper cache marker: %w", merr)
	}

	files := map[string][]byte{}
	for _, line := range strings.Split(string(manifestBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errors.New("corrupt helper cache marker")
		}
		wantSHA := strings.ToLower(fields[0])
		leaf, ok := helperLeaf(fields[1])
		if !ok || len(wantSHA) != 64 {
			return nil, fmt.Errorf("unexpected entry %q in helper cache marker", fields[1])
		}
		if _, dup := files[leaf]; dup {
			return nil, fmt.Errorf("duplicate entry %q in helper cache marker", leaf)
		}
		b, err := readRootFileBounded(ctx, root, leaf, maxHelperBytes)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != wantSHA {
			return nil, fmt.Errorf("cached helper %s checksum mismatch", leaf)
		}
		files[leaf] = b
	}
	if !hasHostHelper(files) {
		return nil, errors.New("helper cache holds no host helper")
	}
	return files, nil
}

func readRootFileBounded(ctx context.Context, root *os.Root, leaf string, limit int64) ([]byte, error) {
	f, err := root.Open(leaf)
	if err != nil {
		return nil, fmt.Errorf("open cached helper %s: %w", leaf, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat cached helper %s: %w", leaf, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cached helper %s is not a regular file", leaf)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("cached helper %s exceeds size limit of %d bytes", leaf, limit)
	}
	b, err := readBounded(ctx, f, limit)
	if err != nil {
		return nil, fmt.Errorf("read cached helper %s: %w", leaf, err)
	}
	return b, nil
}
