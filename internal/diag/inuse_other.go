//go:build !unix

package diag

import (
	"errors"
	"io/fs"
	"os"
)

// closeBeforeRename is true on non-Unix systems where renaming an open file
// can fail.
const closeBeforeRename = true

// markInUse does nothing here: the system does not remove an open file.
func markInUse(*os.File) {}

// lockExclusive does nothing on non-Unix systems.
func lockExclusive(*os.File) error { return nil }

// inUse is false here: os.Remove fails on an open file by itself.
func inUse(string) bool { return false }

// removeIfUnused removes path; on non-Unix systems os.Remove fails on an open file.
func removeIfUnused(path string) bool {
	err := os.Remove(path)
	return err == nil || errors.Is(err, fs.ErrNotExist)
}
