package client

import (
	"bytes"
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

// CopyInRecord holds laptop-recorded copy_in authorisation for one session:
// per-session --copy specs plus the repository and profile layers chosen on
// this laptop when the session was created (never trusted from remote host
// metadata on attach). It marshals as a plain JSON string array when Repo and
// Profile are empty for wire compatibility with earlier copy-in.json files.
type CopyInRecord struct {
	Specs   []string `json:"specs,omitempty"`
	Repo    string   `json:"repo,omitempty"`
	Profile string   `json:"profile,omitempty"`
}

// Empty reports whether r holds no specs, repository or profile.
func (r CopyInRecord) Empty() bool {
	return len(r.Specs) == 0 && r.Repo == "" && r.Profile == ""
}

// Clone returns a copy of r with a fresh Specs slice.
func (r CopyInRecord) Clone() CopyInRecord {
	r.Specs = slices.Clone(r.Specs)
	return r
}

// MarshalJSON encodes r as a legacy string slice when only Specs are present,
// or as a structured object when Repo or Profile is set.
func (r CopyInRecord) MarshalJSON() ([]byte, error) {
	if r.Repo == "" && r.Profile == "" {
		b, err := json.Marshal(r.Specs)
		if err != nil {
			return nil, fmt.Errorf("encode copy-in specs: %w", err)
		}
		return b, nil
	}
	type rawCopyInRecord CopyInRecord
	b, err := json.Marshal(rawCopyInRecord(r))
	if err != nil {
		return nil, fmt.Errorf("encode copy-in record: %w", err)
	}
	return b, nil
}

// UnmarshalJSON decodes both legacy []string entries and structured records.
func (r *CopyInRecord) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*r = CopyInRecord{}
		return nil
	}
	if trimmed[0] == '[' {
		var specs []string
		if err := json.Unmarshal(trimmed, &specs); err != nil {
			return fmt.Errorf("decode copy-in specs: %w", err)
		}
		*r = CopyInRecord{Specs: specs}
		return nil
	}
	type rawCopyInRecord CopyInRecord
	var dec rawCopyInRecord
	if err := json.Unmarshal(trimmed, &dec); err != nil {
		return fmt.Errorf("decode copy-in record: %w", err)
	}
	*r = CopyInRecord(dec)
	return nil
}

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
	if len(specs) == 0 {
		return nil
	}
	return s.RememberCopyInRecord(host, sessionID, CopyInRecord{Specs: specs})
}

// RememberCopyInRecord persists laptop-owned copy_in specs and selected layer
// identifiers (Repo, Profile) for (host, sessionID) in StateDir so attach can
// resend pending copies after restore without trusting remote session metadata.
func RememberCopyInRecord(host, sessionID string, rec CopyInRecord) error {
	return DefaultStore().RememberCopyInRecord(host, sessionID, rec)
}

// RememberCopyInRecord persists laptop-owned copy_in authorisation for
// (host, sessionID) under s.
func (s *Store) RememberCopyInRecord(host, sessionID string, rec CopyInRecord) error {
	if host == "" || sessionID == "" || rec.Empty() {
		return nil
	}
	p := s.orDefault().copyInStorePath()
	unlock, err := lockFileStorePath(p, copyInStoreLockWait)
	if err != nil {
		return fmt.Errorf("lock copy-in store: %w", err)
	}
	defer unlock()

	records, err := loadCopyInRecordsLocked(p)
	if err != nil {
		return err
	}
	records[copyInStoreKey(host, sessionID)] = rec.Clone()
	return saveCopyInRecordsLocked(p, records)
}

// SavedCopyIn returns the laptop-recorded --copy specs for (host, sessionID),
// or nil, nil when none were saved on this laptop.
func SavedCopyIn(host, sessionID string) ([]string, error) {
	return DefaultStore().SavedCopyIn(host, sessionID)
}

// SavedCopyIn returns the laptop-recorded --copy specs for (host, sessionID)
// under s, or nil, nil when none were saved.
func (s *Store) SavedCopyIn(host, sessionID string) ([]string, error) {
	rec, ok, err := s.SavedCopyInRecord(host, sessionID)
	if err != nil || !ok {
		return nil, err
	}
	return rec.Specs, nil
}

// SavedCopyInRecord returns the laptop-recorded copy_in authorisation for
// (host, sessionID), or (zero, false, nil) when none was saved on this laptop.
func SavedCopyInRecord(host, sessionID string) (CopyInRecord, bool, error) {
	return DefaultStore().SavedCopyInRecord(host, sessionID)
}

// SavedCopyInRecord returns the laptop-recorded copy_in authorisation for
// (host, sessionID) under s.
func (s *Store) SavedCopyInRecord(host, sessionID string) (CopyInRecord, bool, error) {
	if host == "" || sessionID == "" {
		return CopyInRecord{}, false, nil
	}
	p := s.orDefault().copyInStorePath()
	releaseMu, err := acquirePathMutex(p, time.Now().Add(copyInStoreLockWait))
	if err != nil {
		return CopyInRecord{}, false, fmt.Errorf("lock copy-in store: %w", err)
	}
	defer releaseMu()

	records, err := loadCopyInRecordsLocked(p)
	if err != nil {
		return CopyInRecord{}, false, err
	}
	rec, ok := records[copyInStoreKey(host, sessionID)]
	if !ok {
		return CopyInRecord{}, false, nil
	}
	return rec.Clone(), true, nil
}

// ForgetCopyIn removes any saved laptop-side --copy specs for (host, sessionID).
func ForgetCopyIn(host, sessionID string) {
	DefaultStore().ForgetCopyIn(host, sessionID)
}

// ForgetCopyIn removes any saved laptop-side --copy specs for (host, sessionID)
// under s.
func (s *Store) ForgetCopyIn(host, sessionID string) {
	if sessionID == "" {
		return
	}
	s.ForgetCopyInBatch(context.Background(), host, []string{sessionID})
}

// ForgetCopyInBatch removes any saved laptop-side --copy specs for (host, id)
// across sessionIDs under s in a single transaction, sharing one bounded lock
// wait that honours ctx and performing at most one atomic rewrite.
func (s *Store) ForgetCopyInBatch(ctx context.Context, host string, sessionIDs []string) {
	if host == "" || len(sessionIDs) == 0 {
		return
	}
	hasID := false
	for _, id := range sessionIDs {
		if id != "" {
			hasID = true
			break
		}
	}
	if !hasID {
		return
	}
	if ctx.Err() != nil {
		return
	}
	p := s.orDefault().copyInStorePath()
	deadline := time.Now().Add(copyInStoreLockWait)
	releaseMu, err := acquirePathMutexContext(ctx, p, deadline)
	if err != nil {
		DebugLog().Debug("lock copy-in store failed", "err", err)
		return
	}
	defer releaseMu()

	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return
	}
	remaining := max(time.Until(deadline), 0)
	unlock, err := lockPathContext(ctx, p+".lock", remaining, true)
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
	changed := false
	for _, sessionID := range sessionIDs {
		if sessionID == "" {
			continue
		}
		key := copyInStoreKey(host, sessionID)
		if _, ok := records[key]; ok {
			delete(records, key)
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := saveCopyInRecordsLocked(p, records); err != nil {
		DebugLog().Debug("save copy-in store failed during forget", "err", err)
	}
}

func loadCopyInRecordsLocked(p string) (map[string]CopyInRecord, error) {
	realDir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]CopyInRecord{}, nil
		}
		return nil, fmt.Errorf("resolve copy-in store folder %s: %w", filepath.Dir(p), err)
	}
	f, fi, why, err := openRegularNoFollowInBase(realDir, filepath.Base(p), nil)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]CopyInRecord{}, nil
		}
		return nil, fmt.Errorf("open copy-in store %s: %w", p, err)
	}
	if why != "" {
		return nil, fmt.Errorf("copy-in store %s: %s", p, why)
	}
	defer f.Close()
	if fi.Size() > copyInStoreMaxBytes {
		return nil, fmt.Errorf("copy-in store %s exceeds %d byte cap", p, copyInStoreMaxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, copyInStoreMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read copy-in store %s: %w", p, err)
	}
	if int64(len(b)) > copyInStoreMaxBytes {
		return nil, fmt.Errorf("copy-in store %s exceeds %d byte cap", p, copyInStoreMaxBytes)
	}
	var records map[string]CopyInRecord
	if err := json.Unmarshal(b, &records); err != nil {
		return nil, fmt.Errorf("decode copy-in store %s: %w", p, err)
	}
	if records == nil {
		records = map[string]CopyInRecord{}
	}
	return records, nil
}

func saveCopyInRecordsLocked(p string, records map[string]CopyInRecord) error {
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
