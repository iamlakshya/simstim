package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The session cache (decision 0011, docs/contributing/cli-spec.md 9.2): the
// sessions each host had when last seen, when each host's list arrived,
// and the session last attached to. The launcher draws from it at once,
// before SSH has connected, and opens where you left off. The picker
// starts from it, and an address without a host learns from it which host
// to ask. What a command acts on is always decided by the host's own list,
// never by the cache.
//
// It is a cache, and advisory. Each writer reads the file first, changes
// only its own hosts, and saves through a temporary file of its own and a
// rename, so no writer renames a half-written file. Two writers at once
// can still lose one change, and the next list mends a lost list. The
// session last attached to is in a file of its own: only an attach writes
// it, and the writers of lists never touch it.

// SessionCache is what the session cache holds.
type SessionCache struct {
	// Sessions holds each host's sessions when last seen.
	Sessions map[string][]Session `json:"sessions,omitempty"`
	// Seen holds when each host's list arrived from the host.
	Seen map[string]time.Time `json:"seen,omitempty"`
	// Last is the session last attached to. It lives in last.json. A
	// launcher.json from before last.json may hold it too.
	Last *LastSession `json:"last,omitempty"`
}

// LastSession is the session last attached to.
type LastSession struct {
	Host string    `json:"host"`
	ID   string    `json:"id"`
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// HostList is one host's list of sessions, and when it arrived from the
// host.
type HostList struct {
	Sessions []Session
	At       time.Time
}

// cacheNow is the clock of the cache. Tests set it.
var cacheNow = time.Now

func (s *Store) cacheTime() time.Time {
	if s != nil && s.roots.Now != nil {
		return s.roots.Now()
	}
	return cacheNow()
}

// staleTemp is the age after which a temporary file that a writer left,
// as at a crash, is removed.
const (
	staleTemp            = time.Hour
	maxSessionCacheBytes = 16 << 20
	maxLastSessionBytes  = 1 << 20
)

// cachePath is a private file in the client's state folder, with the
// sessions of each host. lastPath, beside it, has the session last
// attached to.
func cachePath() string { return filepath.Join(StateDir(), "launcher.json") }
func lastPath() string  { return filepath.Join(StateDir(), "last.json") }

// LoadSessionCache reads the session cache under s. A launcher.json from before
// last.json may hold the last session itself: it counts until last.json
// is written. A file that is missing, oversized or does not parse reads as empty.
func (s *Store) LoadSessionCache() SessionCache {
	dir := s.StateDir()
	if dir == "" {
		return SessionCache{}
	}
	var c SessionCache
	if b, err := readBoundedRegularFile(filepath.Join(dir, "launcher.json"), maxSessionCacheBytes); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if b, err := readBoundedRegularFile(filepath.Join(dir, "last.json"), maxLastSessionBytes); err == nil {
		var last LastSession
		if json.Unmarshal(b, &last) == nil {
			c.Last = &last
		}
	}
	return c
}

// LoadSessionCache delegates to the default Store.
func LoadSessionCache() SessionCache { return DefaultStore().LoadSessionCache() }

// RememberSessions writes the lists that hosts answered with just now to
// the session cache under s. A host that is not in lists keeps what the cache had.
func (s *Store) RememberSessions(lists map[string][]Session) {
	now := s.cacheTime().UTC()
	at := make(map[string]HostList, len(lists))
	for h, l := range lists {
		at[h] = HostList{Sessions: l, At: now}
	}
	s.RememberLists(at)
}

// RememberSessions delegates to the default Store.
func RememberSessions(lists map[string][]Session) { DefaultStore().RememberSessions(lists) }

const sessionCacheLockWait = 5 * time.Second

func (s *Store) updateSessionCache(edit func(*SessionCache) bool) {
	dir := s.StateDir()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	unlock, err := lockPath(filepath.Join(dir, "launcher.json.lock"), sessionCacheLockWait, true)
	if err != nil {
		return
	}
	defer unlock()
	c := s.LoadSessionCache()
	if edit(&c) {
		_ = s.saveSessionCache(c)
	}
}

// RememberLists writes each host's list with the time when it arrived from
// the host under s, which the cache keeps as it is. A list older than the one
// that the cache has for its host changes nothing, and so does one without a
// time, unless the cache's time is in the future, as after the clock was set
// back. A host that is not in lists keeps what the cache had.
func (s *Store) RememberLists(lists map[string]HostList) {
	s.updateSessionCache(func(c *SessionCache) bool {
		changed := false
		for h, l := range lists {
			old := c.Seen[h]
			if l.At.IsZero() || l.At.Before(old) && !old.After(s.cacheTime()) {
				continue
			}
			if c.Sessions == nil {
				c.Sessions = map[string][]Session{}
			}
			if c.Seen == nil {
				c.Seen = map[string]time.Time{}
			}
			c.Sessions[h] = append([]Session(nil), l.Sessions...)
			c.Seen[h] = l.At.UTC()
			changed = true
		}
		return changed
	})
}

// RememberLists delegates to the default Store.
func RememberLists(lists map[string]HostList) { DefaultStore().RememberLists(lists) }

// RememberSession puts the session sess, which a command just started or
// renamed, in host's cached list under s, in place of the row with its ID.
func (s *Store) RememberSession(host string, sess Session) {
	s.updateSessionCache(func(c *SessionCache) bool {
		if c.Sessions == nil {
			c.Sessions = map[string][]Session{}
		}
		list := append([]Session(nil), c.Sessions[host]...)
		replaced := false
		for i := range list {
			if list[i].ID == sess.ID {
				list[i] = sess
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, sess)
		}
		c.Sessions[host] = list
		return true
	})
}

func (s *Store) saveSessionCache(c SessionCache) error {
	dir := s.StateDir()
	if dir == "" {
		return nil
	}
	cp := filepath.Join(dir, "launcher.json")
	lp := filepath.Join(dir, "last.json")
	if c.Last != nil {
		if b, err := json.Marshal(c.Last); err == nil {
			_ = makeOnce(lp, b)
		}
	}
	removeStaleTempsAt(s.cacheTime(), cp, lp)
	return writeCacheFile(cp, SessionCache{Sessions: c.Sessions, Seen: c.Seen})
}

// RememberSession puts the session s, which a command just started or
// renamed, in host's cached list, in place of the row with its ID. The
// time of the list stays: the rest of the list did not arrive.
func RememberSession(host string, s Session) { DefaultStore().RememberSession(host, s) }

// ForgetSession takes the session id, which a command just deleted, out of
// host's cached list under s. The time of the list stays.
func (s *Store) ForgetSession(host, id string) {
	if id == "" {
		return
	}
	s.ForgetSessions(host, []string{id})
}

// ForgetSessions removes every session ID in ids from host's cached list under
// s in a single read-modify-write of launcher.json.
func (s *Store) ForgetSessions(host string, ids []string) {
	if host == "" || len(ids) == 0 {
		return
	}
	s.ForgetSessionsByHost(map[string][]string{host: ids})
}

// ForgetSessionsByHost removes the listed session IDs for each host in a
// single read-modify-write of launcher.json under s.
func (s *Store) ForgetSessionsByHost(byHost map[string][]string) {
	if s.StateDir() == "" || len(byHost) == 0 {
		return
	}
	dropByHost := make(map[string]map[string]struct{}, len(byHost))
	for host, ids := range byHost {
		if host == "" || len(ids) == 0 {
			continue
		}
		set := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			if id != "" {
				set[id] = struct{}{}
			}
		}
		if len(set) > 0 {
			dropByHost[host] = set
		}
	}
	if len(dropByHost) == 0 {
		return
	}
	s.updateSessionCache(func(c *SessionCache) bool {
		if c.Sessions == nil {
			return false
		}
		changed := false
		for host, drop := range dropByHost {
			list := c.Sessions[host]
			if len(list) == 0 {
				continue
			}
			out := make([]Session, 0, len(list))
			for _, sess := range list {
				if _, rm := drop[sess.ID]; rm {
					changed = true
					continue
				}
				out = append(out, sess)
			}
			c.Sessions[host] = out
		}
		return changed
	})
}

// ForgetSession delegates to the default Store.
func ForgetSession(host, id string) { DefaultStore().ForgetSession(host, id) }

// ForgetSessions delegates to the default Store.
func ForgetSessions(host string, ids []string) { DefaultStore().ForgetSessions(host, ids) }

// ForgetSessionsByHost delegates to the default Store.
func ForgetSessionsByHost(byHost map[string][]string) { DefaultStore().ForgetSessionsByHost(byHost) }

func saveSessionCache(c SessionCache) error { return DefaultStore().saveSessionCache(c) }

// LoadLast is the session last attached to under s, for the address "-" and for
// the launcher's start.
func (s *Store) LoadLast() (LastSession, bool) {
	c := s.LoadSessionCache()
	if c.Last == nil || c.Last.Host == "" || c.Last.ID == "" {
		return LastSession{}, false
	}
	return *c.Last, true
}

// RememberLast records a session attached to under s.
func (s *Store) RememberLast(host, id, name string) {
	dir := s.StateDir()
	if dir == "" {
		return
	}
	_ = writeCacheFile(filepath.Join(dir, "last.json"), LastSession{Host: host, ID: id, Name: name, At: s.cacheTime()})
}

// LoadLast delegates to the default Store.
func LoadLast() (LastSession, bool) { return DefaultStore().LoadLast() }

// RememberLast delegates to the default Store.
func RememberLast(host, id, name string) { DefaultStore().RememberLast(host, id, name) }

// makeOnce makes the file p with b in it, unless p exists. It writes a
// temporary file first, and links it to p, which fails when p exists, so p
// is never half written.
func makeOnce(p string, b []byte) error {
	tmp, err := writeTemp(p, b)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Link(tmp, p); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("make %s: %w", p, err)
	}
	return nil
}

// writeCacheFile writes v to p as JSON, through a temporary file and a
// rename.
func writeCacheFile(p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", filepath.Base(p), err)
	}
	return writeFileAtomic(p, b)
}

// writeFileAtomic writes b to a new private (0600) temporary file beside p and
// atomically renames it into place.
func writeFileAtomic(p string, b []byte) error {
	return writePrivateAtomic(p, b)
}

// writeTemp writes b to a new private (0600) temporary file beside p, and
// returns its path. Each writer has its own temporary file, so that two
// writers never rename a half-written one.
func writeTemp(p string, b []byte) (string, error) {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("make %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(p)+".*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp file for %s: %w", filepath.Base(p), err)
	}
	tmp := f.Name()
	werr := f.Chmod(0o600)
	if werr == nil {
		_, werr = f.Write(b)
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("write %s: %w", filepath.Base(p), werr)
	}
	return tmp, nil
}

// removeStaleTempsAt removes the temporary files of the cache that a writer
// left, as at a crash, once they are older than staleTemp. A writer that
// runs now has a newer one.
func removeStaleTempsAt(now time.Time, paths ...string) {
	for _, p := range paths {
		dir, prefix := filepath.Dir(p), filepath.Base(p)+"."
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".tmp") {
				continue
			}
			f := filepath.Join(dir, name)
			if fi, err := os.Stat(f); err == nil && now.Sub(fi.ModTime()) > staleTemp {
				_ = os.Remove(f)
			}
		}
	}
}
