package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

// AuditEntry is one JSON line in the session's trusted audit log
// (paths.AuditLog). It never carries secret values or terminal output.
type AuditEntry struct {
	Time     string `json:"time"`
	Event    string `json:"event"`
	Session  string `json:"session"`
	Wall     string `json:"wall,omitempty"`
	Driver   string `json:"driver,omitempty"`
	Detail   string `json:"detail,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Signal   string `json:"signal,omitempty"`
	OOM      bool   `json:"oom,omitempty"`
}

type auditLog struct {
	mu           sync.Mutex
	f            *os.File
	onErr        func(event string, failures int, err error)
	writeErrors  int
	lastErr      error
	pendingAlert error
	alerted      bool
}

func openAuditLog(path string) (*auditLog, error) {
	if err := paths.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w. Try: check disk space and permissions in the state folder", err)
	}
	return &auditLog{f: f}, nil
}

func (a *auditLog) SetErrorHandler(fn func(event string, failures int, err error)) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.onErr = fn
	a.mu.Unlock()
}

func (a *auditLog) noteErrorLocked(err error) (int, func(event string, failures int, err error)) {
	a.writeErrors++
	a.lastErr = err
	if !a.alerted {
		a.alerted = true
		a.pendingAlert = err
	}
	return a.writeErrors, a.onErr
}

// RecordErr encodes and appends e to the audit log, surfacing any marshal or
// write error to both the caller and the configured error handler.
func (a *auditLog) RecordErr(e AuditEntry) error {
	if a == nil {
		return nil
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		err = fmt.Errorf("encode audit entry %q: %w", e.Event, err)
		a.mu.Lock()
		failures, onErr := a.noteErrorLocked(err)
		a.mu.Unlock()
		if onErr != nil {
			onErr(e.Event, failures, err)
		}
		return err
	}
	b = append(b, '\n')
	a.mu.Lock()
	var werr error
	if a.f == nil {
		werr = errors.New("audit log is closed")
	} else {
		n, err := a.f.Write(b)
		if err != nil {
			werr = fmt.Errorf("write audit entry %q: %w", e.Event, err)
		} else if n != len(b) {
			werr = fmt.Errorf("write audit entry %q: %w", e.Event, io.ErrShortWrite)
		}
	}
	var failures int
	var onErr func(event string, failures int, err error)
	if werr != nil {
		failures, onErr = a.noteErrorLocked(werr)
	}
	a.mu.Unlock()
	if werr != nil && onErr != nil {
		onErr(e.Event, failures, werr)
	}
	return werr
}

func (a *auditLog) Record(e AuditEntry) {
	_ = a.RecordErr(e)
}

func (a *auditLog) TakePendingAlert() (error, bool) {
	if a == nil {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingAlert == nil {
		return nil, false
	}
	err := a.pendingAlert
	a.pendingAlert = nil
	return err, true
}

func (a *auditLog) WriteErrors() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.writeErrors
}

func (a *auditLog) LastErr() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastErr
}

// handleAuditError logs audit-log write failures without acquiring s.mu (some
// audit calls run under s.mu). The first failure is also surfaced to user
// alerts and watch events on the next supervisor tick via TakePendingAlert.
func (s *Supervisor) handleAuditError(event string, failures int, err error) {
	if s == nil || s.log == nil {
		return
	}
	if failures == 1 {
		s.log.Error("audit log write failed; audit history may be incomplete", "event", event, "err", err)
		return
	}
	if failures <= 5 || failures%64 == 0 {
		s.log.Warn("audit log write failed", "event", event, "failures", failures, "err", err)
	}
}

func (a *auditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil {
		return nil
	}
	err := a.f.Close()
	a.f = nil
	if err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	return nil
}
