package wall

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// MaxJSONReadBytes bounds how many bytes ReadJSON will read from a saved JSON
// file inside a session directory.
const MaxJSONReadBytes = 4 << 20

// ReadJSON reads dir/name via os.Root, rejecting non-regular files (such as
// FIFOs) and files larger than MaxJSONReadBytes, and decodes its JSON into dst.
func ReadJSON(dir, name string, dst any) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open dir %s: %w. Try: check that the directory still exists", dir, err)
	}
	defer root.Close()
	f, err := openRootReadNonBlock(root, name)
	if err != nil {
		return fmt.Errorf("read %s: %w. Try: start a new session", name, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w. Try: start a new session", name, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("read %s: not a regular file. Try: start a new session", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxJSONReadBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w. Try: start a new session", name, err)
	}
	if int64(len(b)) > MaxJSONReadBytes {
		return fmt.Errorf("read %s: file exceeds %d-byte limit. Try: start a new session", name, MaxJSONReadBytes)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("decode %s: %w. Try: start a new session", name, err)
	}
	return nil
}
