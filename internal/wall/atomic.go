package wall

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// WriteRootFileAtomic writes data atomically into root/name using a random
// sibling temp file (O_CREATE|O_EXCL|O_WRONLY), explicit chmod, fsync, close
// and root-confined rename, leaving no partial file on error.
func WriteRootFileAtomic(root *os.Root, name string, data []byte, perm os.FileMode) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("generate temp name for %s: %w", name, err)
	}
	tmp := "." + filepath.Base(name) + "." + hex.EncodeToString(randBuf[:]) + ".tmp"
	if dir := filepath.Dir(name); dir != "." && dir != "" {
		tmp = filepath.Join(dir, tmp)
	}
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", name, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file for %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := root.Rename(tmp, name); err != nil {
		return fmt.Errorf("commit %s: %w", name, err)
	}
	committed = true
	return nil
}

// WriteDirFileAtomic writes data atomically into dir/name via os.Root.
func WriteDirFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()
	return WriteRootFileAtomic(root, name, data, perm)
}

// WriteFileAtomic writes data atomically to path via an os.Root opened on its
// parent directory, enforcing mode perm, fsyncing and renaming into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	return WriteDirFileAtomic(filepath.Dir(clean), filepath.Base(clean), data, perm)
}

// WriteJSONAtomic marshals v as indented JSON (with a trailing newline) and
// installs it at path atomically via os.Root with mode perm.
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return WriteFileAtomic(path, append(b, '\n'), perm)
}
