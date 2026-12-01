package microvm

import (
	"fmt"
	"os"
	"path/filepath"
)

// RemovePaths deletes each non-empty path, ignoring missing entries and
// returning the first non-ENOENT error encountered.
func RemovePaths(paths ...string) error {
	var firstErr error
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return firstErr
}

// RemoveSocketPaths removes a microvm's API socket, vsock socket, and any
// extra per-session files (such as fc.json), then removes an empty private
// per-session socket directory under .../v/<id>.
func RemoveSocketPaths(apiSock, vsockSock string, extra ...string) error {
	all := make([]string, 0, 2+len(extra))
	all = append(all, apiSock, vsockSock)
	all = append(all, extra...)
	err := RemovePaths(all...)
	for _, s := range []string{apiSock, vsockSock} {
		if s == "" {
			continue
		}
		dir := filepath.Dir(filepath.Clean(s))
		if filepath.Base(filepath.Dir(dir)) == "v" {
			_ = os.Remove(dir)
		}
	}
	return err
}
