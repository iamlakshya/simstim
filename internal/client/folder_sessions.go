package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	folderSessionsMaxBytes = 4 << 20 // 4 MiB
	folderSessionsLockWait = 5 * time.Second
)

var folderSessionsMu sync.Mutex

// FolderSession maps one (laptop folder, agent, host) tuple to its current
// session on that host (decision 0061).
type FolderSession struct {
	Folder    string    `json:"folder"`
	Agent     string    `json:"agent"`
	Host      string    `json:"host"`
	SessionID string    `json:"session_id"`
	Name      string    `json:"name,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type folderSessionsFile struct {
	Entries []FolderSession `json:"entries"`
}

func folderSessionsPathAt(stateDir string) string {
	return filepath.Join(stateDir, "folder-sessions.json")
}

func folderSessionsPath() string {
	return folderSessionsPathAt(StateDir())
}

// CanonicalFolder turns dir into a stable absolute path with symlinks resolved
// where possible, so aliases such as /tmp and /private/tmp map to one session.
func CanonicalFolder(dir string) string {
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

// LookupFolderSession returns the remembered session for (folder, agent, host).
func LookupFolderSession(folder, agent, host string) (FolderSession, bool) {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || host == "" {
		return FolderSession{}, false
	}
	doc := loadFolderSessions()
	for _, e := range doc.Entries {
		if e.Folder == key && e.Agent == agent && e.Host == host && e.SessionID != "" {
			return e, true
		}
	}
	return FolderSession{}, false
}

// LookupFolderSessionAnyHost returns the most recently updated remembered
// session for (folder, agent) on any host in hosts.
func LookupFolderSessionAnyHost(folder, agent string, hosts []Host) (FolderSession, Host, bool) {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || len(hosts) == 0 {
		return FolderSession{}, Host{}, false
	}
	byName := make(map[string]Host, len(hosts))
	for _, h := range hosts {
		byName[h.Name] = h
	}
	doc := loadFolderSessions()
	var best FolderSession
	var bestHost Host
	found := false
	for _, e := range doc.Entries {
		if e.Folder != key || e.Agent != agent || e.SessionID == "" {
			continue
		}
		h, ok := byName[e.Host]
		if !ok {
			continue
		}
		if !found || e.UpdatedAt.After(best.UpdatedAt) {
			best, bestHost, found = e, h, true
		}
	}
	return best, bestHost, found
}

// RememberFolderSession saves or updates the mapping for (entry.Folder,
// entry.Agent, entry.Host) atomically in the client's state folder.
func RememberFolderSession(entry FolderSession) error {
	entry.Folder = CanonicalFolder(entry.Folder)
	if entry.Folder == "" || entry.Agent == "" || entry.Host == "" || entry.SessionID == "" {
		return errors.New("folder session entry is incomplete")
	}
	if entry.UpdatedAt.IsZero() {
		entry.UpdatedAt = cacheNow().UTC()
	}
	return updateFolderSessions(func(doc *folderSessionsFile) bool {
		for i := range doc.Entries {
			e := doc.Entries[i]
			if e.Folder == entry.Folder && e.Agent == entry.Agent && e.Host == entry.Host {
				doc.Entries[i] = entry
				return true
			}
		}
		doc.Entries = append(doc.Entries, entry)
		return true
	})
}

// ForgetFolderSession removes the mapping for (folder, agent, host).
func ForgetFolderSession(folder, agent, host string) error {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || host == "" {
		return nil
	}
	return updateFolderSessions(func(doc *folderSessionsFile) bool {
		out := doc.Entries[:0]
		changed := false
		for _, e := range doc.Entries {
			if e.Folder == key && e.Agent == agent && e.Host == host {
				changed = true
				continue
			}
			out = append(out, e)
		}
		doc.Entries = out
		return changed
	})
}

// ForgetFolderSessionsByID removes any folder mappings pointing to sessionID
// on host under s.
func (s *Store) ForgetFolderSessionsByID(host, sessionID string) error {
	if host == "" || sessionID == "" {
		return nil
	}
	return updateFolderSessionsAt(folderSessionsPathAt(s.StateDir()), func(doc *folderSessionsFile) bool {
		out := doc.Entries[:0]
		changed := false
		for _, e := range doc.Entries {
			if e.Host == host && e.SessionID == sessionID {
				changed = true
				continue
			}
			out = append(out, e)
		}
		doc.Entries = out
		return changed
	})
}

// ForgetFolderSessionsByID delegates to the default Store.
func ForgetFolderSessionsByID(host, sessionID string) error {
	return DefaultStore().ForgetFolderSessionsByID(host, sessionID)
}

func loadFolderSessionsStrict(p string) (folderSessionsFile, error) {
	var doc folderSessionsFile
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, fmt.Errorf("open folder sessions %s: %w", p, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, folderSessionsMaxBytes+1))
	if err != nil {
		return doc, fmt.Errorf("read folder sessions %s: %w", p, err)
	}
	if int64(len(b)) > folderSessionsMaxBytes {
		return doc, fmt.Errorf("folder sessions %s exceeds %d byte cap", p, folderSessionsMaxBytes)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("decode folder sessions %s: %w", p, err)
	}
	return doc, nil
}

func loadFolderSessions() folderSessionsFile {
	doc, err := loadFolderSessionsStrict(folderSessionsPath())
	if err != nil {
		DebugLog().Debug("folder sessions unreadable", "err", err)
		return folderSessionsFile{}
	}
	return doc
}

func updateFolderSessions(edit func(*folderSessionsFile) bool) error {
	return updateFolderSessionsAt(folderSessionsPath(), edit)
}

func updateFolderSessionsAt(p string, edit func(*folderSessionsFile) bool) error {
	folderSessionsMu.Lock()
	defer folderSessionsMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("make %s: %w", filepath.Dir(p), err)
	}
	unlock, err := lockPath(p+".lock", folderSessionsLockWait, true)
	if err != nil {
		return fmt.Errorf("lock folder sessions: %w", err)
	}
	defer unlock()

	doc, err := loadFolderSessionsStrict(p)
	if err != nil {
		return err
	}
	if !edit(&doc) {
		return nil
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode folder sessions: %w", err)
	}
	if int64(len(b)) > folderSessionsMaxBytes {
		return fmt.Errorf("folder sessions exceeds %d byte cap (%d bytes)", folderSessionsMaxBytes, len(b))
	}
	return writeFileAtomic(p, b)
}
