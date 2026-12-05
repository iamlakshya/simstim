// Package atomicfile writes files atomically via an os.Root-confined temporary
// sibling file with explicit permissions, fsync and rename.
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	renameRetryBudget   = 2 * time.Second
	renameRetryInitial  = time.Millisecond
	renameRetryMaxDelay = 25 * time.Millisecond
)

// WriteRoot writes data atomically into root/name using a random sibling
// temporary file (O_CREATE|O_EXCL|O_WRONLY), explicit chmod, fsync, close and
// root-confined rename, leaving no partial file on error.
func WriteRoot(root *os.Root, name string, data []byte, perm os.FileMode) error {
	return WriteRootCancel(root, name, data, perm, nil)
}

// WriteRootCancel behaves like WriteRoot and aborts before creating the
// temporary file or before committing the rename when checkCancel returns a
// non-nil error.
func WriteRootCancel(root *os.Root, name string, data []byte, perm os.FileMode, checkCancel func() error) error {
	if checkCancel != nil {
		if err := checkCancel(); err != nil {
			return err
		}
	}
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
	closed := false
	defer func() {
		if !committed {
			if !closed {
				_ = f.Close()
			}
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
	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if checkCancel != nil {
		if err := checkCancel(); err != nil {
			return err
		}
	}
	if err := renameWithRetry(func() error { return root.Rename(tmp, name) }, isTransientRenameError, checkCancel, renameRetryBudget); err != nil {
		return fmt.Errorf("commit %s: %w", name, err)
	}
	committed = true
	return nil
}

// renameWithRetry retries transient rename errors (such as Windows
// ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION while another goroutine or
// process briefly reads the destination) up to budget, aborting immediately
// if checkCancel returns a non-nil error.
func renameWithRetry(rename func() error, isTransient func(error) bool, checkCancel func() error, budget time.Duration) error {
	err := rename()
	if err == nil || !isTransient(err) {
		return err
	}
	deadline := time.Now().Add(budget)
	delay := renameRetryInitial
	for time.Now().Before(deadline) {
		if checkCancel != nil {
			if cerr := checkCancel(); cerr != nil {
				return cerr
			}
		}
		time.Sleep(delay)
		if err = rename(); err == nil || !isTransient(err) {
			return err
		}
		delay = min(delay*2, renameRetryMaxDelay)
	}
	return err
}

// WriteDir writes data atomically into dir/name via os.Root.
func WriteDir(dir, name string, data []byte, perm os.FileMode) error {
	return WriteDirCancel(dir, name, data, perm, nil)
}

// WriteDirCancel writes data atomically into dir/name via os.Root, checking
// checkCancel before staging and before committing the rename.
func WriteDirCancel(dir, name string, data []byte, perm os.FileMode, checkCancel func() error) error {
	if checkCancel != nil {
		if err := checkCancel(); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()
	return WriteRootCancel(root, name, data, perm, checkCancel)
}

// WriteFile writes data atomically to path via an os.Root opened on its parent
// directory.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	return WriteFileCancel(path, data, perm, nil)
}

// WriteFileCancel writes data atomically to path via an os.Root opened on its
// parent directory, checking checkCancel before staging and before rename.
func WriteFileCancel(path string, data []byte, perm os.FileMode, checkCancel func() error) error {
	clean := filepath.Clean(path)
	return WriteDirCancel(filepath.Dir(clean), filepath.Base(clean), data, perm, checkCancel)
}
