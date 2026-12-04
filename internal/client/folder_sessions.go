package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"
)

const folderSessionsMaxBytes = 4 << 20 // 4 MiB

var folderSessionsLockWait = 5 * time.Second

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

func (s *Store) folderSessionsPath() string {
	return folderSessionsPathAt(s.orDefault().StateDir())
}

func folderSessionsPath() string {
	return DefaultStore().folderSessionsPath()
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
func LookupFolderSession(folder, agent, host string) (FolderSession, bool, error) {
	return DefaultStore().LookupFolderSession(folder, agent, host)
}

// LookupFolderSession returns the remembered session for (folder, agent, host)
// under s.
func (s *Store) LookupFolderSession(folder, agent, host string) (FolderSession, bool, error) {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || host == "" {
		return FolderSession{}, false, nil
	}
	doc, err := loadFolderSessionsStrict(s.folderSessionsPath())
	if err != nil {
		return FolderSession{}, false, err
	}
	for _, e := range doc.Entries {
		if e.Folder == key && e.Agent == agent && e.Host == host && e.SessionID != "" {
			return e, true, nil
		}
	}
	return FolderSession{}, false, nil
}

// LookupFolderSessionAnyHost returns the most recently updated remembered
// session for (folder, agent) on any host in hosts.
func LookupFolderSessionAnyHost(folder, agent string, hosts []Host) (FolderSession, Host, bool, error) {
	return DefaultStore().LookupFolderSessionAnyHost(folder, agent, hosts)
}

// LookupFolderSessionAnyHost returns the most recently updated remembered
// session for (folder, agent) on any host in hosts under s.
func (s *Store) LookupFolderSessionAnyHost(folder, agent string, hosts []Host) (FolderSession, Host, bool, error) {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || len(hosts) == 0 {
		return FolderSession{}, Host{}, false, nil
	}
	byName := make(map[string]Host, len(hosts))
	for _, h := range hosts {
		byName[h.Name] = h
	}
	doc, err := loadFolderSessionsStrict(s.folderSessionsPath())
	if err != nil {
		return FolderSession{}, Host{}, false, err
	}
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
	return best, bestHost, found, nil
}

// RememberFolderSession saves or updates the mapping for (entry.Folder,
// entry.Agent, entry.Host) atomically in the client's state folder.
func RememberFolderSession(entry FolderSession) error {
	return DefaultStore().RememberFolderSession(entry)
}

// RememberFolderSession saves or updates the mapping for (entry.Folder,
// entry.Agent, entry.Host) atomically under s.
func (s *Store) RememberFolderSession(entry FolderSession) error {
	entry.Folder = CanonicalFolder(entry.Folder)
	if entry.Folder == "" || entry.Agent == "" || entry.Host == "" || entry.SessionID == "" {
		return errors.New("folder session entry is incomplete")
	}
	st := s.orDefault()
	if entry.UpdatedAt.IsZero() {
		entry.UpdatedAt = st.now().UTC()
	}
	return updateFolderSessionsAt(st.folderSessionsPath(), func(doc *folderSessionsFile) bool {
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
	return DefaultStore().ForgetFolderSession(folder, agent, host)
}

// ForgetFolderSession removes the mapping for (folder, agent, host) under s.
func (s *Store) ForgetFolderSession(folder, agent, host string) error {
	key := CanonicalFolder(folder)
	if key == "" || agent == "" || host == "" {
		return nil
	}
	return updateFolderSessionsAt(s.folderSessionsPath(), func(doc *folderSessionsFile) bool {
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
	return updateFolderSessionsAt(s.folderSessionsPath(), func(doc *folderSessionsFile) bool {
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

// ForgetFolderSessionsByHost removes any folder mappings pointing to the
// listed session IDs per host in a single locked update under s.
func (s *Store) ForgetFolderSessionsByHost(byHost map[string][]string) error {
	drop := make(map[string]map[string]bool, len(byHost))
	for host, ids := range byHost {
		if host == "" || len(ids) == 0 {
			continue
		}
		set := drop[host]
		if set == nil {
			set = make(map[string]bool, len(ids))
			drop[host] = set
		}
		for _, id := range ids {
			if id != "" {
				set[id] = true
			}
		}
	}
	if len(drop) == 0 {
		return nil
	}
	return updateFolderSessionsAt(s.folderSessionsPath(), func(doc *folderSessionsFile) bool {
		out := doc.Entries[:0]
		changed := false
		for _, e := range doc.Entries {
			if drop[e.Host][e.SessionID] {
				changed = true
				continue
			}
			out = append(out, e)
		}
		doc.Entries = out
		return changed
	})
}

func loadFolderSessionsStrict(p string) (folderSessionsFile, error) {
	var doc folderSessionsFile
	b, err := readBoundedRegularFile(p, folderSessionsMaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, fmt.Errorf("read folder sessions %s: %w", p, err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("decode folder sessions %s: %w", p, err)
	}
	return doc, nil
}

func updateFolderSessionsAt(p string, edit func(*folderSessionsFile) bool) error {
	unlock, err := lockFileStorePath(p, folderSessionsLockWait)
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
