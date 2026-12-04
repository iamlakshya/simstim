package guest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	errNotRegularFile = errors.New("not a regular file")
	currentEUID       = os.Geteuid
	chownPathFn       = os.Chown

	// chownOpenFileForAgentHook and chownRootDirForAgentHook let non-root tests
	// observe MicroVM ownership updates on newly created agent directories and
	// temp files without requiring root privileges.
	chownOpenFileForAgentHook = chownOpenFileForAgent
	chownRootDirForAgentHook  = defaultChownRootDirForAgent
)

func defaultChownRootDirForAgent(root *os.Root, rel string) error {
	return chownRootDirNoFollow(root, rel, GuestAgentUID, GuestAgentGID)
}

func splitCleanRelParts(rel string) ([]string, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, 0) {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("invalid relative path %q", rel)
		}
	}
	return parts, nil
}

// mkdirAllInRoot creates each missing directory segment of rel inside root
// without following symlinks, rejecting any existing symlink or non-directory
// segment via Lstat, and invokes onDir for each segment when non-nil.
func mkdirAllInRoot(root *os.Root, rel string, perm fs.FileMode, onDir func(root *os.Root, segRel string, created bool) error) error {
	if rel == "" || rel == "." {
		return nil
	}
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return err
	}
	var cur string
	for _, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if err := ensureDirSegmentInRoot(root, cur, perm, onDir); err != nil {
			return err
		}
	}
	return nil
}

func ensureDirSegmentInRoot(root *os.Root, cur string, perm fs.FileMode, onDir func(root *os.Root, segRel string, created bool) error) error {
	err := root.Mkdir(cur, perm)
	if err == nil {
		if onDir != nil {
			return onDir(root, cur, true)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("mkdir %s: %w", cur, err)
	}
	fi, lerr := root.Lstat(cur)
	if lerr != nil {
		return fmt.Errorf("stat dir %s: %w", cur, lerr)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", cur)
	}
	if onDir != nil {
		return onDir(root, cur, false)
	}
	return nil
}

// openRootForAnchorAndPath opens an *os.Root anchored at anchorHint (when
// absDir is equal to or under anchorHint), at /work (when absDir is under an
// existing non-symlink /work), or at / otherwise, returning the clean relative
// slash path from that anchor to absDir.
func openRootForAnchorAndPath(anchorHint, absDir string) (*os.Root, string, error) {
	cleanDir := filepath.Clean(absDir)
	if anchorHint != "" {
		cleanHint := filepath.Clean(anchorHint)
		if cleanDir == cleanHint {
			root, err := os.OpenRoot(cleanHint)
			if err != nil {
				return nil, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return root, "", nil
		}
		if rest, ok := strings.CutPrefix(cleanDir, cleanHint+string(filepath.Separator)); ok {
			root, err := os.OpenRoot(cleanHint)
			if err != nil {
				return nil, "", fmt.Errorf("open anchor %s: %w", cleanHint, err)
			}
			return root, filepath.ToSlash(rest), nil
		}
	}
	if cleanDir == "/work" || strings.HasPrefix(cleanDir, "/work/") {
		if fi, err := os.Lstat("/work"); err == nil && fi.Mode()&fs.ModeSymlink == 0 && fi.IsDir() {
			root, rerr := os.OpenRoot("/work")
			if rerr != nil {
				return nil, "", fmt.Errorf("open anchor /work: %w", rerr)
			}
			rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(cleanDir, "/work")), "/")
			return root, rel, nil
		}
	}
	walkDir := cleanDir
	if runtime.GOOS == "darwin" {
		// macOS maps /var -> /private/var and /tmp -> /private/tmp at the OS
		// root; normalize only those two system aliases so os.OpenRoot("/")
		// still rejects every symlink under tempdirs and user paths.
		switch {
		case walkDir == "/var" || strings.HasPrefix(walkDir, "/var/"):
			walkDir = "/private" + walkDir
		case walkDir == "/tmp" || strings.HasPrefix(walkDir, "/tmp/"):
			walkDir = "/private" + walkDir
		}
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, "", fmt.Errorf("open root /: %w", err)
	}
	return root, strings.TrimPrefix(filepath.ToSlash(walkDir), "/"), nil
}

// mkdirAllNoFollow creates absDir segment by segment inside an anchored
// *os.Root without following symlinks and returns an *os.Root pinned on absDir.
func mkdirAllNoFollow(anchorHint, absDir string, perm fs.FileMode, onDir func(root *os.Root, segRel string, created bool) error) (*os.Root, error) {
	anchorRoot, rel, err := openRootForAnchorAndPath(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return anchorRoot, nil
	}
	if err := mkdirAllInRoot(anchorRoot, rel, perm, onDir); err != nil {
		_ = anchorRoot.Close()
		return nil, err
	}
	dirRoot, err := anchorRoot.OpenRoot(rel)
	_ = anchorRoot.Close()
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", absDir, err)
	}
	return dirRoot, nil
}

// openExistingDirNoFollow opens an existing directory at absDir strictly
// without following any symlink along the path from its anchor.
func openExistingDirNoFollow(anchorHint, absDir string) (*os.Root, error) {
	anchorRoot, rel, err := openRootForAnchorAndPath(anchorHint, absDir)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		return anchorRoot, nil
	}
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		_ = anchorRoot.Close()
		return nil, err
	}
	var cur string
	for _, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, lerr := anchorRoot.Lstat(cur)
		if lerr != nil {
			_ = anchorRoot.Close()
			return nil, fmt.Errorf("stat dir %s: %w", cur, lerr)
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			_ = anchorRoot.Close()
			return nil, fmt.Errorf("%s is not a directory", cur)
		}
	}
	dirRoot, err := anchorRoot.OpenRoot(rel)
	_ = anchorRoot.Close()
	if err != nil {
		return nil, fmt.Errorf("open dir %s: %w", absDir, err)
	}
	return dirRoot, nil
}

// createRootTempFile creates a uniquely named temporary file inside root (under
// dir when non-empty and not ".") using O_CREATE|O_EXCL, retrying on collisions.
func createRootTempFile(root *os.Root, dir, prefix string, flag int, perm fs.FileMode) (string, *os.File, error) {
	var raw [8]byte
	for range 8 {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", nil, fmt.Errorf("generate temp name: %w", err)
		}
		name := prefix + hex.EncodeToString(raw[:])
		tmpRel := name
		if dir != "." && dir != "" {
			tmpRel = dir + "/" + name
		}
		f, err := root.OpenFile(tmpRel, flag|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return tmpRel, f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", nil, fmt.Errorf("create temp file %s: %w", tmpRel, err)
		}
	}
	return "", nil, os.ErrExist
}

// writeAtomicRootFile writes data to a unique temporary file beside rel inside
// root using O_CREATE|O_EXCL, sets exact permissions via f.Chmod before close
// so process umask cannot alter them, removes the temp file on any error, and
// atomically renames it into place.
func writeAtomicRootFile(root *os.Root, rel string, data []byte, perm fs.FileMode) error {
	return writeAtomicRootFileForAgent(root, rel, data, perm, false)
}

func writeAtomicRootFileForAgent(root *os.Root, rel string, data []byte, perm fs.FileMode, chownAgent bool) error {
	dir := path.Dir(rel)
	tmp, f, err := createRootTempFile(root, dir, "."+path.Base(rel)+".tmp-", os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if chownAgent {
		if err := chownOpenFileForAgentHook(f); err != nil {
			_ = f.Close()
			return fmt.Errorf("chown %s: %w", tmp, err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := root.Rename(tmp, rel); err != nil {
		return fmt.Errorf("install %s: %w", rel, err)
	}
	cleanup = false
	return nil
}
