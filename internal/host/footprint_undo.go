package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

func undoFootprint(entries []FootprintEntry, res *api.PurgeResult) {
	home, _ := os.UserHomeDir()
	tiDir := filepath.Join(home, ".terminfo")
	for i := len(entries) - 1; i >= 0; i-- {
		undoFootprintEntry(entries[i], home, tiDir, res)
	}
}

func undoFootprintEntry(e FootprintEntry, home, tiDir string, res *api.PurgeResult) {
	switch e.Kind {
	case FootprintLinger:
		if e.Before != "off" || !SystemdUser() {
			return
		}
		if err := disableLingerFn(e.Target); err != nil {
			res.Kept = append(res.Kept, err.Error())
		} else {
			res.Removed = append(res.Removed, "linger for "+e.Target)
		}
	case FootprintTerminfo:
		if (e.Before != "absent" && e.Before != "dir_absent") || e.Path == "" || home == "" {
			return
		}
		clean := filepath.Clean(e.Path)
		if !strings.HasPrefix(clean, filepath.Clean(tiDir)+string(filepath.Separator)) {
			return
		}
		removeFootprintPath(clean, home, res)
	case FootprintUnit:
		if e.Before != "absent" || e.Path == "" || home == "" {
			return
		}
		clean := filepath.Clean(e.Path)
		if !ownUnitFile(clean) {
			return
		}
		removeFootprintPath(clean, home, res)
	case FootprintSlice:
		// purgeUnitsAndSlice reverted the slice. The revert leaves the
		// drop-in folder that set-property made, so remove it and its
		// parents while they are empty.
		if home != "" {
			removeEmptyParents(filepath.Join(home, ".config", "systemd", "user.control"), home)
		}
	}
}

// ownUnitFile reports whether p is one of the user units the helper installs,
// in the user unit folder, so a changed footprint file cannot direct the
// purge at any other file.
func ownUnitFile(p string) bool {
	if filepath.Dir(p) != filepath.Clean(userUnitDir()) {
		return false
	}
	switch filepath.Base(p) {
	case restoreUnit(), idleUnit("timer"), idleUnit("service"):
		return true
	}
	return false
}

func removeFootprintPath(clean, home string, res *api.PurgeResult) {
	if exists(clean) {
		if err := os.Remove(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(clean, home), err))
		} else {
			res.Removed = append(res.Removed, homeRel(clean, home))
		}
	}
	removeEmptyParents(filepath.Dir(clean), home)
}
