package procrun

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PublishDirAtomic replaces destDir with stageDir without deleting an existing
// destDir before stageDir is ready. If destDir already exists, it is moved to
// a sibling backup path first; if renaming stageDir into place fails, the
// backup is restored.
func PublishDirAtomic(stageDir, destDir string) error {
	cleanDest := filepath.Clean(destDir)
	parent := filepath.Dir(cleanDest)
	base := filepath.Base(cleanDest)

	var backupDir string
	if _, err := os.Lstat(cleanDest); err == nil {
		var randBuf [8]byte
		if _, rerr := rand.Read(randBuf[:]); rerr != nil {
			return fmt.Errorf("generate backup name for %s: %w", base, rerr)
		}
		backupDir = filepath.Join(parent, "."+base+".old-"+hex.EncodeToString(randBuf[:]))
		if rerr := os.Rename(cleanDest, backupDir); rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("move previous %s aside: %w", base, rerr)
			}
			backupDir = ""
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", cleanDest, err)
	}

	if err := os.Rename(stageDir, cleanDest); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, cleanDest)
		}
		return fmt.Errorf("publish %s: %w", cleanDest, err)
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}
	return nil
}
