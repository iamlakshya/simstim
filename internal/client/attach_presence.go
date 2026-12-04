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
	"time"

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

func (s *Store) attachedSessionsDir() string {
	return filepath.Join(s.StateDir(), "attached")
}

func (s *Store) attachedLockPath() string {
	return filepath.Join(s.StateDir(), "attached.lock")
}

// RegisterLocalAttach records that this laptop process is currently attached
// to host/session by holding a shared file lock on a private marker file under
// s.StateDir()/attached/. Holding a shared lock allows other processes on
// Windows (where LockFileEx locks are mandatory) to read byte 0 while probing
// liveness with a non-blocking exclusive lock, and closing before rename/remove
// avoids Windows sharing violations. If the process exits unexpectedly, the OS
// releases the lock automatically so watchers never treat stale files as active.
func (s *Store) RegisterLocalAttach(host, session string) func() {
	if host == "" || session == "" {
		return func() {}
	}
	st := s.orDefault()
	dir := st.attachedSessionsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	seq := attachPresenceSeq.Add(1)
	pid := os.Getpid()
	tmpPath := filepath.Join(dir, fmt.Sprintf("%d-%d.tmp", pid, seq))
	path := filepath.Join(dir, fmt.Sprintf("%d-%d.json", pid, seq))
	if err := writeTempAttachMarker(tmpPath, localAttachRecord{Host: host, Session: session, PID: pid}); err != nil {
		return func() {}
	}
	dirLock := st.attachedLockPath()
	unlockDir, err := filelock.Lock(dirLock, 2*time.Second, true)
	if err != nil {
		_ = os.Remove(tmpPath)
		return func() {}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		unlockDir()
		_ = os.Remove(tmpPath)
		return func() {}
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		_ = os.Remove(path)
		unlockDir()
		return func() {}
	}
	ok, err := filelock.TryLockFile(f, false)
	if err != nil || !ok {
		_ = f.Close()
		_ = os.Remove(path)
		unlockDir()
		return func() {}
	}
	unlockDir()
	var once sync.Once
	return func() {
		once.Do(func() {
			u, uerr := filelock.Lock(dirLock, 2*time.Second, true)
			_ = filelock.UnlockFile(f)
			_ = f.Close()
			_ = os.Remove(path)
			if uerr == nil {
				u()
			}
		})
	}
}

// RegisterLocalAttach delegates to the default Store.
func RegisterLocalAttach(host, session string) func() {
	return DefaultStore().RegisterLocalAttach(host, session)
}

func writeTempAttachMarker(tmpPath string, rec localAttachRecord) error {
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create attach marker %s: %w", tmpPath, err)
	}
	werr := writeLocalAttachRecord(f, rec)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmpPath)
		if werr != nil {
			return werr
		}
		return fmt.Errorf("close attach marker %s: %w", tmpPath, cerr)
	}
	return nil
}

// attachRecordWriter writes the marshalled presence marker to f. Tests swap it
// to simulate write errors.
var attachRecordWriter = func(w io.Writer, b []byte) (int, error) { return w.Write(b) }

// attachPresenceTryLock probes a presence marker's advisory lock. Tests swap it
// to simulate OS locking errors.
var attachPresenceTryLock = filelock.TryLockFile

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
// currently attached to host/session under s. Unlocked stale marker files left
// behind by crashed processes are removed as they are encountered.
func (s *Store) IsLocallyAttached(host, session string) bool {
	if host == "" || session == "" {
		return false
	}
	st := s.orDefault()
	dir := st.attachedSessionsDir()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return false
	}
	unlockDir, err := filelock.Lock(st.attachedLockPath(), 2*time.Second, true)
	if err != nil {
		return false
	}
	defer unlockDir()
	entries, err = os.ReadDir(dir)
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

// IsLocallyAttached delegates to the default Store.
func IsLocallyAttached(host, session string) bool {
	return DefaultStore().IsLocallyAttached(host, session)
}

func markerMatchesActiveAttach(path, host, session string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	locked, err := attachPresenceTryLock(f, true)
	if err != nil {
		_ = f.Close()
		return false
	}
	if locked {
		// No live process holds this marker anymore; unlock and close before
		// removing so Windows allows deletion. Caller holds attached.lock.
		_ = filelock.UnlockFile(f)
		_ = f.Close()
		_ = os.Remove(path)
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

// DefaultPresenceFile returns the presence file path configured in s's
// environment via <BRAND>_PRESENCE_FILE, falling back to
// CLAUDE_CLIENT_PRESENCE_FILE.
func (s *Store) DefaultPresenceFile() string {
	st := s.orDefault()
	if p := strings.TrimSpace(st.Getenv(brand.Env("PRESENCE_FILE"))); p != "" {
		return p
	}
	return strings.TrimSpace(st.Getenv(claudePresenceEnv))
}

// DefaultPresenceFile delegates to the default Store.
func DefaultPresenceFile() string {
	return DefaultStore().DefaultPresenceFile()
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
