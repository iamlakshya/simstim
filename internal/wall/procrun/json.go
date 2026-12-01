package procrun

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// WriteJSONAtomic marshals v as indented JSON with a trailing newline and
// writes it atomically into dir/name via os.Root (temp file + Sync + Close +
// Rename), leaving no partial file on error.
func WriteJSONAtomic(dir, name string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return WriteFileAtomic(dir, name, append(b, '\n'), perm)
}

// WriteFileAtomic writes data atomically into dir/name via os.Root using a
// random sibling temp file, Sync, Close and Rename.
func WriteFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()
	return WriteRootFileAtomic(root, name, data, perm)
}

// WriteRootFileAtomic writes data atomically into root/name using a random
// sibling temp file, Sync, Close and Rename.
func WriteRootFileAtomic(root *os.Root, name string, data []byte, perm os.FileMode) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("generate temp name for %s: %w", name, err)
	}
	tmp := "." + name + "." + hex.EncodeToString(randBuf[:]) + ".tmp"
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

// ReadJSON reads dir/name via os.Root and decodes its JSON into dst.
func ReadJSON(dir, name string, dst any) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open dir %s: %w. Try: check that the directory still exists", dir, err)
	}
	defer root.Close()
	b, err := root.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read %s: %w. Try: start a new session", name, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("decode %s: %w. Try: start a new session", name, err)
	}
	return nil
}
