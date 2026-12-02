package client

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/filelock"
)

const claudePresenceEnv = "CLAUDE_CLIENT_PRESENCE_FILE"

var attachPresenceSeq atomic.Uint64

type localAttachRecord struct {
	Host    string `json:"host"`
	Session string `json:"session"`
	PID     int    `json:"pid"`
}

func attachedSessionsDir() string {
	return filepath.Join(StateDir(), "attached")
}

// RegisterLocalAttach records that this laptop process is currently attached
// to host/session by holding an exclusive flock on a private marker file under
// StateDir()/attached/. If the process exits unexpectedly, the OS releases the
// lock automatically so watchers never treat stale files as active attaches.
func RegisterLocalAttach(host, session string) func() {
	if host == "" || session == "" {
		return func() {}
	}
	dir := attachedSessionsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	seq := attachPresenceSeq.Add(1)
	pid := os.Getpid()
	tmpPath := filepath.Join(dir, fmt.Sprintf("%d-%d.tmp", pid, seq))
	path := filepath.Join(dir, fmt.Sprintf("%d-%d.json", pid, seq))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	ok, err := filelock.TryLockFile(f, true)
	if err != nil || !ok {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return func() {}
	}
	if err := writeLocalAttachRecord(f, localAttachRecord{Host: host, Session: session, PID: pid}); err != nil {
		_ = os.Remove(tmpPath)
		_ = filelock.UnlockFile(f)
		_ = f.Close()
		return func() {}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		_ = filelock.UnlockFile(f)
		_ = f.Close()
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = os.Remove(path)
			_ = filelock.UnlockFile(f)
			_ = f.Close()
		})
	}
}

// attachRecordWriter writes the marshalled presence marker to f. Tests swap it
// to simulate write errors.
var attachRecordWriter = func(w io.Writer, b []byte) (int, error) { return w.Write(b) }

func writeLocalAttachRecord(w io.Writer, rec localAttachRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode local attach record: %w", err)
	}
	b = append(b, '\n')
	n, err := attachRecordWriter(w, b)
	if err != nil {
		return fmt.Errorf("write local attach record: %w", err)
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

// IsLocallyAttached reports whether any live attach process on this laptop is
// currently attached to host/session. Unlocked stale marker files left behind
// by crashed processes are removed as they are encountered.
func IsLocallyAttached(host, session string) bool {
	if host == "" || session == "" {
		return false
	}
	dir := attachedSessionsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if markerMatchesActiveAttach(filepath.Join(dir, entry.Name()), host, session) {
			return true
		}
	}
	return false
}

func markerMatchesActiveAttach(path, host, session string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	locked, err := filelock.TryLockFile(f, true)
	if err == nil && locked {
		// No live process holds this marker anymore; remove the stale file.
		_ = os.Remove(path)
		_ = filelock.UnlockFile(f)
		_ = f.Close()
		return false
	}
	data, readErr := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if readErr != nil {
		return false
	}
	var rec localAttachRecord
	if json.Unmarshal(data, &rec) != nil {
		return false
	}
	return rec.Host == host && rec.Session == session
}

// DefaultPresenceFile returns the presence file path configured via
// <BRAND>_PRESENCE_FILE, falling back to CLAUDE_CLIENT_PRESENCE_FILE.
func DefaultPresenceFile() string {
	if p := strings.TrimSpace(os.Getenv(brand.Env("PRESENCE_FILE"))); p != "" {
		return p
	}
	return strings.TrimSpace(os.Getenv(claudePresenceEnv))
}

// PresenceFileActive reports whether path names an existing presence file,
// indicating the user is already active at the laptop and notifications should
// be suppressed.
func PresenceFileActive(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
