package microvm

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// SessionIDFromOpenArg resolves and validates a session ID from either a bare
// session ID or a session directory path passed to wall.Driver.Open.
func SessionIDFromOpenArg(driver, sessionDirOrID string) (string, error) {
	trimmed := strings.TrimSpace(sessionDirOrID)
	if trimmed == "" {
		return "", fmt.Errorf("%s open: missing session ID or directory. Try: pass a valid session directory", driver)
	}
	clean := filepath.Clean(trimmed)
	if clean == "." || clean == ".." || clean == string(filepath.Separator) {
		return "", fmt.Errorf("%s open: invalid session directory %q. Try: pass a valid session directory", driver, sessionDirOrID)
	}
	id := filepath.Base(clean)
	if !api.ValidSessionID(id) {
		return "", fmt.Errorf("%s open: invalid session ID %q. Try: pass a valid session ID or directory", driver, id)
	}
	return id, nil
}

// ErrOpenedKillUnsupported is returned by opened microvm handles that cannot
// forcibly terminate a VMM process without an owned process handle.
var ErrOpenedKillUnsupported = errors.New("cannot force-kill an opened microvm without an owned process handle")
