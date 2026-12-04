package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const copyInStoreMaxBytes = 1 << 20 // 1 MiB

var copyInStoreLockWait = 5 * time.Second

func (s *Store) copyInStorePath() string { return filepath.Join(s.StateDir(), "copy-in.json") }

func copyInStorePath() string { return DefaultStore().copyInStorePath() }

func copyInStoreKey(host, sessionID string) string { return host + "/" + sessionID }

// RememberCopyIn records a session's laptop-side --copy specs in StateDir so
// attach can re-upload them after a boot-time restore without ever trusting
// paths returned by a remote host (spec 17.3, G10).
func RememberCopyIn(host, sessionID string, specs []string) error {
	return DefaultStore().RememberCopyIn(host, sessionID, specs)
}

// RememberCopyIn records a session's laptop-side --copy specs under s.
func (s *Store) RememberCopyIn(host, sessionID string, specs []string) error {
	if host == "" || sessionID == "" || len(specs) == 0 {
		return nil
	}
	p := s.orDefault().copyInStorePath()
	unlock, err := lockFileStorePath(context.Background(), p, copyInStoreLockWait)
	if err != nil {
		return fmt.Errorf("lock copy-in store: %w", err)
	}
	defer unlock()

	records, err := loadCopyInRecordsLocked(p)
	if err != nil {
		return err
	}
	records[copyInStoreKey(host, sessionID)] = slices.Clone(specs)
	return saveCopyInRecordsLocked(p, records)
}

// SavedCopyIn returns the laptop-recorded --copy specs for (host, sessionID),
// or nil when none were saved on this laptop.
func SavedCopyIn(host, sessionID string) []string {
	return DefaultStore().SavedCopyIn(host, sessionID)
}

// SavedCopyIn returns the laptop-recorded --copy specs for (host, sessionID)
// under s, or nil when none were saved.
func (s *Store) SavedCopyIn(host, sessionID string) []string {
	if host == "" || sessionID == "" {
		return nil
	}
	p := s.orDefault().copyInStorePath()
	releaseMu, err := acquirePathMutex(context.Background(), p, time.Now().Add(copyInStoreLockWait))
	if err != nil {
		DebugLog().Debug("copy-in store mutex busy", "err", err)
		return nil
	}
	defer releaseMu()

	records, err := loadCopyInRecordsLocked(p)
	if err != nil {
		DebugLog().Debug("copy-in store unreadable", "err", err)
		return nil
	}
	return slices.Clone(records[copyInStoreKey(host, sessionID)])
}

// ForgetCopyIn removes any saved laptop-side --copy specs for (host, sessionID).
func ForgetCopyIn(host, sessionID string) {
	DefaultStore().ForgetCopyIn(host, sessionID)
}

// ForgetCopyIn removes any saved laptop-side --copy specs for (host, sessionID)
// under s.
func (s *Store) ForgetCopyIn(host, sessionID string) {
	if host == "" || sessionID == "" {
		return
	}
	p := s.orDefault().copyInStorePath()
	deadline := time.Now().Add(copyInStoreLockWait)
	releaseMu, err := acquirePathMutex(context.Background(), p, deadline)
	if err != nil {
		DebugLog().Debug("lock copy-in store failed", "err", err)
		return
	}
	defer releaseMu()

	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return
	}
	remaining := max(time.Until(deadline), 0)
	unlock, err := lockPath(p+".lock", remaining, true)
	if err != nil {
		DebugLog().Debug("lock copy-in store failed", "err", err)
		return
	}
	defer unlock()

	records, err := loadCopyInRecordsLocked(p)
	if err != nil {
		DebugLog().Debug("copy-in store unreadable during forget", "err", err)
		return
	}
	key := copyInStoreKey(host, sessionID)
	if _, ok := records[key]; !ok {
		return
	}
	delete(records, key)
	if err := saveCopyInRecordsLocked(p, records); err != nil {
		DebugLog().Debug("save copy-in store failed during forget", "err", err)
	}
}

func loadCopyInRecordsLocked(p string) (map[string][]string, error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect copy-in store %s: %w", p, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("copy-in store %s is not a regular file", p)
	}
	if fi.Size() > copyInStoreMaxBytes {
		return nil, fmt.Errorf("copy-in store %s exceeds %d byte cap", p, copyInStoreMaxBytes)
	}
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, fmt.Errorf("open state folder for copy-in store: %w", err)
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(p))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string][]string{}, nil
		}
		return nil, fmt.Errorf("open copy-in store %s: %w", p, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, copyInStoreMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read copy-in store %s: %w", p, err)
	}
	if int64(len(b)) > copyInStoreMaxBytes {
		return nil, fmt.Errorf("copy-in store %s exceeds %d byte cap", p, copyInStoreMaxBytes)
	}
	var records map[string][]string
	if err := json.Unmarshal(b, &records); err != nil {
		return nil, fmt.Errorf("decode copy-in store %s: %w", p, err)
	}
	if records == nil {
		records = map[string][]string{}
	}
	return records, nil
}

func saveCopyInRecordsLocked(p string, records map[string][]string) error {
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("encode copy-in records: %w", err)
	}
	data = append(data, '\n')
	if int64(len(data)) > copyInStoreMaxBytes {
		return fmt.Errorf("copy-in store exceeds %d byte cap (%d bytes)", copyInStoreMaxBytes, len(data))
	}
	if err := writeFileAtomic(p, data); err != nil {
		return fmt.Errorf("save copy-in records: %w", err)
	}
	return nil
}
