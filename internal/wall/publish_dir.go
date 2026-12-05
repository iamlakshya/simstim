package wall

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	renameDirFn    = os.Rename
	removeAllDirFn = os.RemoveAll
)

// PublishDirAtomic replaces destDir with stageDir without deleting an existing
// destDir before stageDir is ready. It verifies stageDir exists before moving
// destDir aside, joins any rollback rename failure (naming the backup path)
// onto the publication error, and surfaces backup cleanup failures after
// attempting to make read-only subdirectories writable.
func PublishDirAtomic(stageDir, destDir string) error {
	cleanStage := filepath.Clean(stageDir)
	cleanDest := filepath.Clean(destDir)
	if _, err := os.Lstat(cleanStage); err != nil {
		return fmt.Errorf("stat staged %s: %w", cleanStage, err)
	}

	parent := filepath.Dir(cleanDest)
	base := filepath.Base(cleanDest)

	var backupDir string
	if _, err := os.Lstat(cleanDest); err == nil {
		var randBuf [8]byte
		if _, rerr := rand.Read(randBuf[:]); rerr != nil {
			return fmt.Errorf("generate backup name for %s: %w", base, rerr)
		}
		backupDir = filepath.Join(parent, "."+base+".old-"+hex.EncodeToString(randBuf[:]))
		if rerr := renameDirFn(cleanDest, backupDir); rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("move previous %s aside: %w", base, rerr)
			}
			backupDir = ""
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", cleanDest, err)
	}

	if err := renameDirFn(cleanStage, cleanDest); err != nil {
		pubErr := fmt.Errorf("publish %s: %w", cleanDest, err)
		if backupDir != "" {
			if rbErr := renameDirFn(backupDir, cleanDest); rbErr != nil {
				return errors.Join(pubErr, fmt.Errorf("restore previous %s from backup %s: %w", cleanDest, backupDir, rbErr))
			}
		}
		return pubErr
	}
	if backupDir != "" {
		if err := removeBackupTree(backupDir); err != nil {
			return fmt.Errorf("published %s, but failed to remove previous backup %s: %w", cleanDest, backupDir, err)
		}
	}
	return nil
}

func removeBackupTree(dir string) error {
	if err := removeAllDirFn(dir); err == nil {
		return nil
	}
	// Make read-only directories inside the backup tree writable so unpacked
	// read-only runtime trees can be deleted cleanly, then retry once.
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700) //nolint:gosec // G302: owner-only 0700 directory permission required to traverse and unlink children
		}
		return werr
	})
	return removeAllDirFn(dir)
}
