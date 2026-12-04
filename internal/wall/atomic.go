package wall

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/iamlakshya/simstim/internal/atomicfile"
)

// WriteRootFileAtomic writes data atomically into root/name using a random
// sibling temp file (O_CREATE|O_EXCL|O_WRONLY), explicit chmod, fsync, close
// and root-confined rename, leaving no partial file on error.
func WriteRootFileAtomic(root *os.Root, name string, data []byte, perm os.FileMode) error {
	return atomicfile.WriteRoot(root, name, data, perm)
}

// WriteDirFileAtomic writes data atomically into dir/name via os.Root.
func WriteDirFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	return atomicfile.WriteDir(dir, name, data, perm)
}

// WriteFileAtomic writes data atomically to path via an os.Root opened on its
// parent directory, enforcing mode perm, fsyncing and renaming into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return atomicfile.WriteFile(path, data, perm)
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
