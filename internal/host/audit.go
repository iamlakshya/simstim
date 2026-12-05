package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

// AppendAuditEntry appends one trusted JSON audit line to sessionID's
// audit.jsonl using the same format as the supervisor's audit log.
func AppendAuditEntry(sessionID, event, wallLevel, driver, detail string) {
	if err := appendAuditEntry(sessionID, event, wallLevel, driver, detail); err != nil {
		// Best-effort audit write: record failure to stderr without failing
		// the already-completed host action.
		fmt.Fprintf(os.Stderr, "audit log write failed for session %s (%s): %v\n", sessionID, event, err)
	}
}

func appendAuditEntry(sessionID, event, wallLevel, driver, detail string) error {
	path := paths.AuditLog(sessionID)
	if err := paths.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("ensure audit directory: %w", err)
	}
	rec := struct {
		Time    string `json:"time"`
		Event   string `json:"event"`
		Session string `json:"session"`
		Wall    string `json:"wall,omitempty"`
		Driver  string `json:"driver,omitempty"`
		Detail  string `json:"detail,omitempty"`
	}{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Event:   event,
		Session: sessionID,
		Wall:    wallLevel,
		Driver:  driver,
		Detail:  api.CleanText(detail, 500),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode audit entry: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	_, writeErr := f.Write(append(b, '\n'))
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write audit log: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit log: %w", closeErr)
	}
	return nil
}
