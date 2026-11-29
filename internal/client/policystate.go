package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// PolicyLockPath returns ~/.local/state/<name>/policy.lock (spec 8.8 step 1).
func PolicyLockPath() string { return filepath.Join(StateDir(), "policy.lock") }

// PolicyPendingPath returns ~/.local/state/<name>/policy-pending.json (spec 8.8 step 3).
func PolicyPendingPath() string { return filepath.Join(StateDir(), "policy-pending.json") }

// LaptopLockdownPath returns ~/.local/state/<name>/lockdown.json (spec 8.8 step 4).
func LaptopLockdownPath() string { return filepath.Join(StateDir(), "lockdown.json") }

// LockPolicy acquires the exclusive policy.lock file held while writing a
// policy layer file and pushing policy.replace (spec 8.8 step 1).
func LockPolicy(ctx context.Context) (func(), error) {
	if err := os.MkdirAll(StateDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	return lockPathContext(ctx, PolicyLockPath(), 15*time.Second, true)
}

// LaptopLockdownRecord persists laptop-side lockdown state in StateDir()/lockdown.json.
type LaptopLockdownRecord struct {
	Enabled   bool      `json:"enabled"`
	All       bool      `json:"all,omitempty"`
	Hosts     []string  `json:"hosts,omitempty"`
	Excluded  []string  `json:"excluded,omitempty"`
	Host      string    `json:"host,omitempty"` // legacy single-host field kept for read compatibility
	UpdatedAt time.Time `json:"updated_at"`
}

func normalizeLockdownRecord(rec LaptopLockdownRecord) LaptopLockdownRecord {
	if !rec.Enabled {
		return rec
	}
	if !rec.All && len(rec.Hosts) == 0 {
		if h := strings.TrimSpace(rec.Host); h != "" {
			rec.Hosts = []string{h}
		} else {
			rec.All = true
		}
	}
	rec.Host = ""
	return rec
}

// LaptopLockdownEnabled reports whether lockdown is active on this laptop for
// hostName (or globally/for any host when hostName is empty).
func LaptopLockdownEnabled(hostName string) bool {
	rec, ok := LoadLaptopLockdown()
	if !ok || !rec.Enabled {
		return false
	}
	rec = normalizeLockdownRecord(rec)
	hostName = strings.TrimSpace(hostName)
	if rec.All {
		return hostName == "" || !slices.Contains(rec.Excluded, hostName)
	}
	if hostName == "" {
		return len(rec.Hosts) > 0
	}
	return slices.Contains(rec.Hosts, hostName)
}

// LoadLaptopLockdown reads StateDir()/lockdown.json if present.
func LoadLaptopLockdown() (LaptopLockdownRecord, bool) {
	raw, err := os.ReadFile(LaptopLockdownPath())
	if err != nil {
		return LaptopLockdownRecord{}, false
	}
	var rec LaptopLockdownRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return LaptopLockdownRecord{Enabled: true, All: true}, true
	}
	return normalizeLockdownRecord(rec), rec.Enabled
}

// SetLaptopLockdown updates or removes StateDir()/lockdown.json atomically.
// When hostName is empty, enable/disable applies globally; when hostName is
// set, only that host is locked down or lifted without clobbering other hosts.
func SetLaptopLockdown(enable bool, hostName string) error {
	p := LaptopLockdownPath()
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		if !enable {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove %s: %w", p, err)
			}
			return nil
		}
		return writeStateJSON(p, LaptopLockdownRecord{
			Enabled:   true,
			All:       true,
			UpdatedAt: time.Now().UTC(),
		})
	}
	rec, ok := LoadLaptopLockdown()
	if enable {
		if ok && rec.All {
			rec.Excluded = removeStringSorted(rec.Excluded, hostName)
		} else {
			rec.Enabled = true
			rec.All = false
			rec.Excluded = nil
			rec.Hosts = addStringSorted(rec.Hosts, hostName)
		}
		rec.Host = ""
		rec.UpdatedAt = time.Now().UTC()
		return writeStateJSON(p, rec)
	}
	if !ok || !rec.Enabled {
		return nil
	}
	if rec.All {
		rec.Excluded = addStringSorted(rec.Excluded, hostName)
		rec.Host = ""
		rec.UpdatedAt = time.Now().UTC()
		return writeStateJSON(p, rec)
	}
	rec.Hosts = removeStringSorted(rec.Hosts, hostName)
	if len(rec.Hosts) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
		return nil
	}
	rec.Host = ""
	rec.UpdatedAt = time.Now().UTC()
	return writeStateJSON(p, rec)
}

func addStringSorted(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	out := append(slices.Clone(list), item)
	slices.Sort(out)
	return out
}

func removeStringSorted(list []string, item string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == item })
}

// PolicyPendingEntry records pending policy or lockdown deliveries for one host
// that could not be reached (isolation spec 8.8 step 3 & 4).
type PolicyPendingEntry struct {
	Host      string    `json:"host"`
	Layers    bool      `json:"layers,omitempty"`
	Lockdown  *bool     `json:"lockdown,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PolicyPendingFile is the on-disk shape of StateDir()/policy-pending.json.
type PolicyPendingFile struct {
	Hosts map[string]PolicyPendingEntry `json:"hosts"`
}

// LoadPolicyPending reads StateDir()/policy-pending.json (empty when absent).
func LoadPolicyPending() PolicyPendingFile {
	raw, err := os.ReadFile(PolicyPendingPath())
	if err != nil {
		return PolicyPendingFile{Hosts: map[string]PolicyPendingEntry{}}
	}
	var pf PolicyPendingFile
	if err := json.Unmarshal(raw, &pf); err != nil || pf.Hosts == nil {
		return PolicyPendingFile{Hosts: map[string]PolicyPendingEntry{}}
	}
	return pf
}

// MarkPolicyPending records hosts as needing layer and/or lockdown delivery at
// next contact.
func MarkPolicyPending(hosts []string, layers bool, lockdown *bool) error {
	if len(hosts) == 0 {
		return nil
	}
	pf := LoadPolicyPending()
	now := time.Now().UTC()
	for _, name := range hosts {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		e := pf.Hosts[name]
		e.Host = name
		if layers {
			e.Layers = true
		}
		if lockdown != nil {
			v := *lockdown
			e.Lockdown = &v
		}
		e.UpdatedAt = now
		pf.Hosts[name] = e
	}
	return savePolicyPending(pf)
}

// ClearPolicyPending removes cleared flags for hostName from policy-pending.json.
func ClearPolicyPending(hostName string, clearedLayers, clearedLockdown bool) error {
	pf := LoadPolicyPending()
	e, ok := pf.Hosts[hostName]
	if !ok {
		return nil
	}
	if clearedLayers {
		e.Layers = false
	}
	if clearedLockdown {
		e.Lockdown = nil
	}
	if !e.Layers && e.Lockdown == nil {
		delete(pf.Hosts, hostName)
	} else {
		e.UpdatedAt = time.Now().UTC()
		pf.Hosts[hostName] = e
	}
	return savePolicyPending(pf)
}

func savePolicyPending(pf PolicyPendingFile) error {
	p := PolicyPendingPath()
	if len(pf.Hosts) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
		return nil
	}
	return writeStateJSON(p, pf)
}

func writeStateJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s: %w", path, err)
	}
	return nil
}

// PolicyScope filters which hosts and running sandboxes a live policy push reaches.
type PolicyScope struct {
	Kind string // "all", "host", "repo", "profile"
	Name string
}

// SessionConfigLayers builds the local config layers (all, host, matching repo
// sections, profile) and deterministic LayersHash for one session.
func SessionConfigLayers(s Settings, h *Host, sess Session) (layers []api.Layer, matchedRepos []string, hash string, err error) {
	prof := strings.TrimSpace(sess.Profile)
	if prof != "" {
		if _, ok := s.Profiles[prof]; !ok {
			// If the session's profile was deleted from config.toml, omit it
			// instead of failing hash comparison so ls/apply still flag drift.
			prof = ""
		}
	}
	layers, _, matchedRepos, err = BuildConfigLayers(s, h, sess.Repo, prof, nil)
	if err != nil {
		return nil, nil, "", err
	}
	return layers, matchedRepos, grant.LayersHash(layers), nil
}

// SessionPolicyDrifted reports whether a running walled primary session's
// recorded LayersHash differs from the local laptop policy files.
func SessionPolicyDrifted(s Settings, h *Host, sess Session) bool {
	if !IsRunningWalledPrimary(sess) || sess.LayersHash == "" {
		return false
	}
	_, _, localHash, err := SessionConfigLayers(s, h, sess)
	if err != nil || localHash == "" {
		return false
	}
	return localHash != sess.LayersHash
}

// IsRunningWalledPrimary reports whether sess is an active primary walled
// sandbox (not stopped/ended and not a child session inside another sandbox).
func IsRunningWalledPrimary(sess Session) bool {
	return api.IsWalled(sess.Wall) && sess.Alive && !Ended(sess) && sess.SandboxOf == ""
}

// SessionMatchesScope reports whether sess is reached by scope.
func SessionMatchesScope(s Settings, h Host, sess Session, scope PolicyScope) bool {
	if !IsRunningWalledPrimary(sess) {
		return false
	}
	switch scope.Kind {
	case "", "all":
		return true
	case "host":
		return h.Name == scope.Name
	case "repo":
		if slices.Contains(sess.RepoSections, scope.Name) {
			return true
		}
		if sess.Repo == "" {
			return false
		}
		matched := MatchRepoSections(sess.Repo, map[string]PolicyLayer{scope.Name: {}})
		return len(matched) > 0
	case "profile":
		if sess.Profile == scope.Name {
			return true
		}
		if sess.Profile == "" {
			_, activeProf, _, err := BuildConfigLayers(s, &h, sess.Repo, "", nil)
			return err == nil && activeProf == scope.Name
		}
		return false
	default:
		return false
	}
}
