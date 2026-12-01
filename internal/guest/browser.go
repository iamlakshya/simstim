package guest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// BrowserHelperPath returns the path of the guest BROWSER helper script inside
// runDir (isolation spec 17.2).
func BrowserHelperPath(runDir string) string {
	return filepath.Join(runDir, "browser")
}

const browserHelperScript = `#!/bin/sh
if [ $# -gt 0 ]; then
  printf '\nOpen in your browser: %s\n' "$1" >/dev/tty 2>/dev/null || printf '\nOpen in your browser: %s\n' "$1"
fi
`

func writeBrowserHelper(runDir string, microVM bool) error {
	perm := fs.FileMode(0o700)
	if microVM {
		perm = 0o755
	}
	root, err := os.OpenRoot(runDir)
	if err != nil {
		return fmt.Errorf("open guest browser helper dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	if err := writeAtomicRootFile(root, "browser", []byte(browserHelperScript), perm); err != nil {
		return fmt.Errorf("write guest browser helper: %w", err)
	}
	return nil
}
