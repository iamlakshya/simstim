package image

import (
	"archive/tar"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// rootfsSkippedPath reports whether cleanName is a root-only or host-sensitive
// /etc entry omitted from unprivileged read-only process/gVisor rootfs trees.
func rootfsSkippedPath(cleanName string) bool {
	switch cleanName {
	case "etc/shadow", "etc/gshadow", "etc/sudoers", "etc/sudoers.d", "etc/environment", "etc/ssh":
		return true
	}
	return strings.HasPrefix(cleanName, "etc/sudoers.d/") || strings.HasPrefix(cleanName, "etc/ssh/")
}

// ExtractRootfs unpacks a FilterTar-normalised PAX tar stream into a
// directory at destDir whose contents are sealed read-only. The caller seals
// destDir itself with sealRootfsTop once it is in its final place. Extraction stays strictly confined inside a
// sibling staging directory via os.OpenRoot before atomic rename into place.
func ExtractRootfs(r io.Reader, ref, destDir string, lim Limits) (RootfsRecord, error) {
	lim = lim.withDefaults()
	parent := filepath.Dir(destDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return RootfsRecord{}, fmt.Errorf("create rootfs parent directory: %w", err)
	}
	stage, err := os.MkdirTemp(parent, ".rootfs-stage-*")
	if err != nil {
		return RootfsRecord{}, fmt.Errorf("create rootfs staging directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = RemoveTree(stage)
		}
	}()

	rec, err := extractRootfsIntoStage(r, ref, stage, lim)
	if err != nil {
		return RootfsRecord{}, err
	}
	if err := prepareRootfsMountpoints(stage); err != nil {
		return RootfsRecord{}, err
	}
	if err := sealRootfsReadOnly(stage); err != nil {
		return RootfsRecord{}, err
	}
	if err := replaceDirWithRollback(stage, destDir, false); err != nil {
		return RootfsRecord{}, err
	}
	cleanup = false
	return rec, nil
}

// replaceDirWithRollback swaps stage into destDir without deleting any prior
// destDir before stage is ready, rolling back the prior directory if the final
// rename fails. When sealDest is true, destDir's top directory is sealed
// read-only (0555) after the swap.
func replaceDirWithRollback(stage, destDir string, sealDest bool) error {
	var backup string
	var hadPrior bool
	if fi, serr := os.Lstat(destDir); serr == nil {
		hadPrior = true
		if fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
			// Restore owner write bit on top dir so macOS allows renaming it.
			_ = os.Chmod(destDir, 0o755) //nolint:gosec // G302: temporary write bit for rename
		}
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return fmt.Errorf("generate rootfs backup name: %w", err)
		}
		backup = filepath.Join(filepath.Dir(destDir), ".rootfs-prev-"+hex.EncodeToString(rnd[:]))
		if err := os.Rename(destDir, backup); err != nil {
			if sealDest && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
				_ = sealRootfsTop(destDir)
			}
			return fmt.Errorf("stage existing rootfs aside: %w", err)
		}
	}
	if err := os.Rename(stage, destDir); err != nil {
		if hadPrior {
			_ = os.Rename(backup, destDir)
			if sealDest {
				_ = sealRootfsTop(destDir)
			}
		}
		return fmt.Errorf("install rootfs directory: %w", err)
	}
	if sealDest {
		if err := sealRootfsTop(destDir); err != nil {
			_ = RemoveTree(destDir)
			if hadPrior {
				_ = os.Rename(backup, destDir)
				_ = sealRootfsTop(destDir)
			}
			return err
		}
	}
	if hadPrior {
		_ = RemoveTree(backup)
	}
	return nil
}

func extractRootfsIntoStage(r io.Reader, ref, stage string, lim Limits) (RootfsRecord, error) {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return RootfsRecord{}, fmt.Errorf("open rootfs staging dir: %w", err)
	}
	defer root.Close()

	hasher := sha256.New()
	tr := tar.NewReader(io.TeeReader(r, hasher))
	copyBuf := make([]byte, 32<<10)
	skipped := map[string]bool{}
	var entries, totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return RootfsRecord{}, badLayer(ref, fmt.Sprintf("read flattened tar: %v", err), err)
		}
		cleanName, err := cleanEntryPath(hdr.Name, lim.MaxPathBytes, ref)
		if err != nil {
			return RootfsRecord{}, err
		}
		if cleanName == "." || rootfsSkippedPath(cleanName) {
			continue
		}
		entries++
		if entries > lim.MaxEntries {
			return RootfsRecord{}, tooLarge(ref, fmt.Sprintf("rootfs exceeds %d entries", lim.MaxEntries))
		}
		n, err := extractOneEntry(root, tr, hdr, cleanName, ref, lim, copyBuf, skipped)
		if err != nil {
			return RootfsRecord{}, err
		}
		if n > lim.MaxUncompressedBytes-totalBytes {
			return RootfsRecord{}, tooLarge(ref, fmt.Sprintf("rootfs unpacks to more than %d bytes", lim.MaxUncompressedBytes))
		}
		totalBytes += n
	}
	if _, err := io.Copy(io.Discard, io.TeeReader(r, hasher)); err != nil {
		return RootfsRecord{}, badLayer(ref, fmt.Sprintf("drain flattened tar: %v", err), err)
	}
	return RootfsRecord{
		TarSHA256: hex.EncodeToString(hasher.Sum(nil)),
		Entries:   entries,
		Bytes:     totalBytes,
	}, nil
}

func extractOneEntry(root *os.Root, tr *tar.Reader, hdr *tar.Header, cleanName, ref string, lim Limits, copyBuf []byte, skipped map[string]bool) (int64, error) {
	tf := hdr.Typeflag
	if tf == 0 {
		tf = tar.TypeReg
	}
	switch tf {
	case tar.TypeDir:
		delete(skipped, cleanName)
		if err := ensureRootDirs(root, cleanName); err != nil {
			return 0, fmt.Errorf("mkdir %s: %w", cleanName, err)
		}
		return 0, nil
	case tar.TypeReg:
		delete(skipped, cleanName)
		return extractRegularFile(root, tr, hdr, cleanName, copyBuf)
	case tar.TypeSymlink:
		delete(skipped, cleanName)
		if err := ensureParentRootDirs(root, cleanName); err != nil {
			return 0, fmt.Errorf("mkdir parent of symlink %s: %w", cleanName, err)
		}
		_ = removeNonDir(root, cleanName)
		if err := root.Symlink(hdr.Linkname, cleanName); err != nil {
			return 0, fmt.Errorf("symlink %s -> %s: %w", cleanName, hdr.Linkname, err)
		}
		return 0, nil
	case tar.TypeLink:
		target, err := cleanEntryPath(hdr.Linkname, lim.MaxPathBytes, ref)
		if err != nil {
			return 0, err
		}
		if rootfsSkippedPath(target) || skipped[target] {
			skipped[cleanName] = true
			return 0, nil
		}
		delete(skipped, cleanName)
		if err := ensureParentRootDirs(root, cleanName); err != nil {
			return 0, fmt.Errorf("mkdir parent of hardlink %s: %w", cleanName, err)
		}
		_ = removeNonDir(root, cleanName)
		if err := root.Link(target, cleanName); err != nil {
			return 0, fmt.Errorf("hardlink %s -> %s: %w", cleanName, target, err)
		}
		return 0, nil
	case tar.TypeFifo, tar.TypeChar, tar.TypeBlock:
		// Device nodes and static FIFOs are not needed inside read-only sandboxes.
		skipped[cleanName] = true
		return 0, nil
	default:
		return 0, badLayer(ref, fmt.Sprintf("unsupported tar entry type %q for %s", tf, cleanName), nil)
	}
}

func extractRegularFile(root *os.Root, tr *tar.Reader, hdr *tar.Header, cleanName string, copyBuf []byte) (int64, error) {
	if err := ensureParentRootDirs(root, cleanName); err != nil {
		return 0, fmt.Errorf("mkdir parent of %s: %w", cleanName, err)
	}
	_ = removeNonDir(root, cleanName)
	mode := normaliseStageFileMode(hdr.Mode)
	f, err := root.OpenFile(cleanName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", cleanName, err)
	}
	var (
		n       int64
		copyErr error
	)
	if hdr.Size > 0 {
		n, copyErr = io.CopyBuffer(f, io.LimitReader(tr, hdr.Size), copyBuf)
		if copyErr == nil && n < hdr.Size {
			copyErr = io.ErrUnexpectedEOF
		}
	}
	closeErr := f.Close()
	if copyErr != nil {
		return 0, fmt.Errorf("write %s: %w", cleanName, copyErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close %s: %w", cleanName, closeErr)
	}
	if err := root.Chmod(cleanName, mode); err != nil {
		return 0, fmt.Errorf("chmod %s: %w", cleanName, err)
	}
	return n, nil
}

func normaliseStageFileMode(raw int64) fs.FileMode {
	// Keep owner-writable during extraction so hard links and replacements stay
	// smooth, strip setuid/setgid, and preserve whether the file is executable.
	perm := fs.FileMode(raw) & 0o777 //nolint:gosec // G115: masked to 9 POSIX permission bits
	if perm&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

func ensureParentRootDirs(root *os.Root, cleanName string) error {
	dir := filepath.Dir(filepath.FromSlash(cleanName))
	if dir == "." || dir == "" {
		return nil
	}
	return ensureRootDirs(root, filepath.ToSlash(dir))
}

func ensureRootDirs(root *os.Root, slashPath string) error {
	if slashPath == "" || slashPath == "." {
		return nil
	}
	if err := root.MkdirAll(filepath.FromSlash(slashPath), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", slashPath, err)
	}
	return nil
}

func removeNonDir(root *os.Root, cleanName string) error {
	fi, err := root.Lstat(cleanName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", cleanName, err)
	}
	if fi.IsDir() {
		return nil
	}
	if err := root.Remove(cleanName); err != nil {
		return fmt.Errorf("remove %s: %w", cleanName, err)
	}
	return nil
}

// prepareRootfsMountpoints ensures every mountpoint needed by bwrap --ro-bind /
// and runsc exists in stage before the rootfs tree is sealed read-only.
func prepareRootfsMountpoints(stage string) error {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return fmt.Errorf("open rootfs stage for mountpoints: %w", err)
	}
	defer root.Close()

	dirs := []string{
		"proc",
		"dev",
		"sys",
		"tmp",
		"var",
		"var/tmp",
		"run",
		"home",
		"home/agent",
		"work",
		"mnt",
		"opt",
		"opt/" + brand.Name,
		"opt/" + brand.Name + "/bin",
		"opt/agents",
		"etc",
	}
	for _, d := range dirs {
		if err := root.MkdirAll(filepath.FromSlash(d), 0o755); err != nil {
			return fmt.Errorf("create mountpoint %s: %w", d, err)
		}
	}
	for _, name := range []string{"etc/passwd", "etc/group", "etc/hosts", "etc/resolv.conf"} {
		fi, err := root.Lstat(name)
		if err == nil && fi.Mode().IsRegular() {
			continue
		}
		if err == nil {
			_ = root.Remove(name)
		}
		f, cerr := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if cerr != nil {
			return fmt.Errorf("create mountpoint file %s: %w", name, cerr)
		}
		_ = f.Close()
	}
	return nil
}

// sealRootfsReadOnly removes write bits from every regular file and directory
// in stage (bottom-up so parent directories stay writable while sealing children).
func sealRootfsReadOnly(stage string) error {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return fmt.Errorf("open rootfs stage for sealing: %w", err)
	}
	defer root.Close()

	var dirs []string
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, rel)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		mode := fs.FileMode(0o444)
		if info.Mode()&0o111 != 0 {
			mode = 0o555
		}
		if err := root.Chmod(rel, mode); err != nil {
			return fmt.Errorf("chmod %s: %w", rel, err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("seal rootfs files read-only: %w", err)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if err := root.Chmod(d, 0o555); err != nil {
			return fmt.Errorf("seal rootfs dir %s read-only: %w", d, err)
		}
	}
	if err := root.Close(); err != nil {
		return fmt.Errorf("close rootfs stage: %w", err)
	}
	// The top folder stays writable until it is renamed into place: macOS
	// refuses to move a folder that its owner cannot write, as the move
	// changes its ".." entry. sealRootfsTop seals it after the rename.
	return nil
}

// sealRootfsTop makes the installed rootfs folder itself read-only, after
// sealRootfsReadOnly sealed everything inside it and the rename put it in place.
func sealRootfsTop(dir string) error {
	if err := os.Chmod(dir, 0o555); err != nil { //nolint:gosec // sealed read-only rootfs root requires 0555 for traversal
		return fmt.Errorf("seal rootfs root read-only: %w", err)
	}
	return nil
}

// RemoveTree removes dir even when subdirectories inside it are read-only
// (such as sealed unpacked rootfs directories).
func RemoveTree(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // restore owner rwx so RemoveAll can delete sealed 0555 rootfs dirs
		if root, oerr := os.OpenRoot(dir); oerr == nil {
			makeRootWritable(root, ".")
			_ = root.Close()
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	return nil
}

func makeRootWritable(root *os.Root, rel string) {
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		sub := e.Name()
		if rel != "." {
			sub = rel + "/" + sub
		}
		_ = root.Chmod(sub, 0o700)
		makeRootWritable(root, sub)
	}
}
