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

func defaultChownRootDirForAgent(dir *pinnedDir, rel string) error {
	return dir.chown(GuestAgentUID, GuestAgentGID, rel)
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

func validateCleanLeafName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("invalid leaf name %q", name)
	}
	return nil
}

func normalizeSystemWalkPath(absDir string) string {
	walkDir := filepath.Clean(absDir)
	if runtime.GOOS == "darwin" {
		// macOS maps /var -> /private/var and /tmp -> /private/tmp at the OS
		// root; normalize only those two system aliases so O_NOFOLLOW walks
		// from / still reject every symlink under tempdirs and user paths.
		switch {
		case walkDir == "/var" || strings.HasPrefix(walkDir, "/var/"):
			walkDir = "/private" + walkDir
		case walkDir == "/tmp" || strings.HasPrefix(walkDir, "/tmp/"):
			walkDir = "/private" + walkDir
		}
	}
	return walkDir
}

func randomTempSuffix() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate temp name: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// createRootTempFile creates a uniquely named temporary file inside root (under
// dir when non-empty and not ".") using O_CREATE|O_EXCL, retrying on collisions.
func createRootTempFile(root *os.Root, dir, prefix string, flag int, perm fs.FileMode) (string, *os.File, error) {
	for range 8 {
		suffix, err := randomTempSuffix()
		if err != nil {
			return "", nil, err
		}
		name := prefix + suffix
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
