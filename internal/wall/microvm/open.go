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
		return "", HintError(driver+" open: missing session ID or directory", "Pass a valid session directory.")
	}
	clean := filepath.Clean(trimmed)
	if clean == "." || clean == ".." || clean == string(filepath.Separator) {
		return "", HintError(fmt.Sprintf("%s open: invalid session directory %q", driver, sessionDirOrID), "Pass a valid session directory.")
	}
	id := filepath.Base(clean)
	if !api.ValidSessionID(id) {
		return "", HintError(fmt.Sprintf("%s open: invalid session ID %q", driver, id), "Pass a valid session ID or directory.")
	}
	return id, nil
}

// ErrOpenedKillUnsupported is returned by opened microvm handles that cannot
// forcibly terminate a VMM process without an owned process handle.
var ErrOpenedKillUnsupported = errors.New("cannot force-kill an opened microvm without an owned process handle")
