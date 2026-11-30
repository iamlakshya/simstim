//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openRootFileNoFollowNonBlock(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := root.OpenFile(name, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	return f, nil
}

// writeConfigInSessionRoot writes fc.json / nitro-fc.json inside vms/<id>/
// using os.Root so symlinks can never be followed (isolation spec 21.9).
func writeConfigInSessionRoot(vmsDir, sessionID, name string, raw []byte, uid, gid int, ops runtimeOps) error {
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return fmt.Errorf("open vms root: %w", err)
	}
	defer vmsRoot.Close()
	sessRoot, err := vmsRoot.OpenRoot(sessionID)
	if err != nil {
		return fmt.Errorf("open session vm dir: %w", err)
	}
	defer sessRoot.Close()

	tmpName := "." + name + ".new"
	_ = sessRoot.Remove(tmpName)
	f, err := sessRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = sessRoot.Remove(tmpName)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := ops.ChownFile(f, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", name, err)
	}
	if err := f.Chmod(0o640); err != nil {
		return fmt.Errorf("chmod %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := sessRoot.Rename(tmpName, filepath.Base(name)); err != nil {
		return fmt.Errorf("rename %s: %w", name, err)
	}
	ok = true
	ops.DirFSync(sessRoot)
	return nil
}
