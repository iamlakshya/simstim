package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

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

func folderSessionsPath() string {
	return filepath.Join(StateDir(), "folder-sessions.json")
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

// ForgetFolderSessionsByID removes any folder mappings pointing to sessionID on host.
func ForgetFolderSessionsByID(host, sessionID string) error {
	if host == "" || sessionID == "" {
		return nil
	}
	return updateFolderSessions(func(doc *folderSessionsFile) bool {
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

func loadFolderSessions() folderSessionsFile {
	var doc folderSessionsFile
	b, err := os.ReadFile(folderSessionsPath())
	if err != nil {
		return doc
	}
	_ = json.Unmarshal(b, &doc)
	return doc
}

func updateFolderSessions(edit func(*folderSessionsFile) bool) error {
	p := folderSessionsPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("make %s: %w", filepath.Dir(p), err)
	}
	doc := loadFolderSessions()
	if !edit(&doc) {
		return nil
	}
	return writeCacheFile(p, doc)
}
