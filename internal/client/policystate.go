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

const maxPolicyStateBytes = 1 << 20

// PolicyLockPath returns <state>/policy.lock under s (spec 8.8 step 1).
func (s *Store) PolicyLockPath() string { return filepath.Join(s.StateDir(), "policy.lock") }

// PolicyPendingPath returns <state>/policy-pending.json under s (spec 8.8 step 3).
func (s *Store) PolicyPendingPath() string { return filepath.Join(s.StateDir(), "policy-pending.json") }

// LaptopLockdownPath returns <state>/lockdown.json under s (spec 8.8 step 4).
func (s *Store) LaptopLockdownPath() string { return filepath.Join(s.StateDir(), "lockdown.json") }

// PolicyLockPath returns ~/.local/state/<name>/policy.lock (spec 8.8 step 1).
func PolicyLockPath() string { return DefaultStore().PolicyLockPath() }

// PolicyPendingPath returns ~/.local/state/<name>/policy-pending.json (spec 8.8 step 3).
func PolicyPendingPath() string { return DefaultStore().PolicyPendingPath() }

// LaptopLockdownPath returns ~/.local/state/<name>/lockdown.json (spec 8.8 step 4).
func LaptopLockdownPath() string { return DefaultStore().LaptopLockdownPath() }

// LockPolicy acquires the exclusive policy.lock file held while writing a
// policy layer file and pushing policy.replace (spec 8.8 step 1).
func LockPolicy(ctx context.Context) (func(), error) {
	st := storeFromContext(ctx)
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	return lockPathContext(ctx, st.PolicyLockPath(), 15*time.Second, true)
}

func withPolicyStateLock(ctx context.Context, path string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	unlock, err := lockPathContext(ctx, path+".lock", 10*time.Second, true)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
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

// LaptopLockdownEnabled reports whether lockdown is active under s for
// hostName (or globally/for any host when hostName is empty).
func (s *Store) LaptopLockdownEnabled(hostName string) bool {
	rec, ok, err := s.loadLaptopLockdown()
	if err != nil {
		DebugLog().Warn("failed to read laptop lockdown state; failing closed", "err", err)
	}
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

// LaptopLockdownEnabled reports whether lockdown is active on this laptop for
// hostName (or globally/for any host when hostName is empty).
func LaptopLockdownEnabled(hostName string) bool {
	return DefaultStore().LaptopLockdownEnabled(hostName)
}

// LoadLaptopLockdown reads StateDir()/lockdown.json if present. Any read or
// parse error other than os.ErrNotExist fails closed with global lockdown.
func LoadLaptopLockdown() (LaptopLockdownRecord, bool) {
	rec, ok, err := DefaultStore().loadLaptopLockdown()
	if err != nil {
		DebugLog().Warn("failed to read laptop lockdown state; failing closed", "err", err)
	}
	return rec, ok
}

func (s *Store) loadLaptopLockdown() (LaptopLockdownRecord, bool, error) {
	p := s.LaptopLockdownPath()
	raw, err := readBoundedRegularFile(p, maxPolicyStateBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LaptopLockdownRecord{}, false, nil
		}
		return LaptopLockdownRecord{Enabled: true, All: true}, true, fmt.Errorf("read %s: %w", p, err)
	}
	var rec LaptopLockdownRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return LaptopLockdownRecord{Enabled: true, All: true}, true, fmt.Errorf("parse %s: %w", p, err)
	}
	return normalizeLockdownRecord(rec), rec.Enabled, nil
}

// SetLaptopLockdown updates or removes StateDir()/lockdown.json atomically.
// When hostName is empty, enable/disable applies globally; when hostName is
// set, only that host is locked down or lifted without clobbering other hosts.
func SetLaptopLockdown(enable bool, hostName string) error {
	return DefaultStore().SetLaptopLockdown(context.Background(), enable, hostName)
}

// SetLaptopLockdown updates or removes lockdown.json under s atomically under
// an exclusive lock.
func (s *Store) SetLaptopLockdown(ctx context.Context, enable bool, hostName string) error {
	p := s.LaptopLockdownPath()
	hostName = strings.TrimSpace(hostName)
	return withPolicyStateLock(ctx, p, func() error {
		now := s.now().UTC()
		if hostName == "" {
			if !enable {
				if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("remove %s: %w", p, err)
				}
				return nil
			}
			return writeStateJSON(ctx, p, LaptopLockdownRecord{
				Enabled:   true,
				All:       true,
				UpdatedAt: now,
			})
		}
		rec, ok, err := s.loadLaptopLockdown()
		if err != nil {
			return err
		}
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
			rec.UpdatedAt = now
			return writeStateJSON(ctx, p, rec)
		}
		if !ok || !rec.Enabled {
			return nil
		}
		if rec.All {
			rec.Excluded = addStringSorted(rec.Excluded, hostName)
			rec.Host = ""
			rec.UpdatedAt = now
			return writeStateJSON(ctx, p, rec)
		}
		rec.Hosts = removeStringSorted(rec.Hosts, hostName)
		if len(rec.Hosts) == 0 {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove %s: %w", p, err)
			}
			return nil
		}
		rec.Host = ""
		rec.UpdatedAt = now
		return writeStateJSON(ctx, p, rec)
	})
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
	Host        string    `json:"host"`
	Layers      bool      `json:"layers,omitempty"`
	LayersGen   uint64    `json:"layers_gen,omitempty"`
	Lockdown    *bool     `json:"lockdown,omitempty"`
	LockdownGen uint64    `json:"lockdown_gen,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// PolicyPendingFile is the on-disk shape of StateDir()/policy-pending.json.
type PolicyPendingFile struct {
	Hosts map[string]PolicyPendingEntry `json:"hosts"`
}

// LoadPolicyPending reads policy-pending.json under s, returning an empty map
// only when the file does not exist.
func (s *Store) LoadPolicyPending() (PolicyPendingFile, error) {
	return loadPolicyPendingStrict(s.PolicyPendingPath())
}

// LoadPolicyPending reads StateDir()/policy-pending.json, returning an empty
// map only when the file does not exist.
func LoadPolicyPending() (PolicyPendingFile, error) {
	return DefaultStore().LoadPolicyPending()
}

func loadPolicyPendingStrict(path string) (PolicyPendingFile, error) {
	raw, err := readBoundedRegularFile(path, maxPolicyStateBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PolicyPendingFile{Hosts: map[string]PolicyPendingEntry{}}, nil
		}
		return PolicyPendingFile{}, fmt.Errorf("read %s: %w", path, err)
	}
	var pf PolicyPendingFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return PolicyPendingFile{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if pf.Hosts == nil {
		pf.Hosts = map[string]PolicyPendingEntry{}
	}
	return pf, nil
}

// MarkPolicyPending records hosts as needing layer and/or lockdown delivery at
// next contact under an exclusive lock.
func MarkPolicyPending(hosts []string, layers bool, lockdown *bool) error {
	return DefaultStore().MarkPolicyPending(context.Background(), hosts, layers, lockdown)
}

// MarkPolicyPending records hosts as needing layer and/or lockdown delivery
// under s, serialized with an exclusive lock.
func (s *Store) MarkPolicyPending(ctx context.Context, hosts []string, layers bool, lockdown *bool) error {
	if len(hosts) == 0 {
		return nil
	}
	p := s.PolicyPendingPath()
	return withPolicyStateLock(ctx, p, func() error {
		pf, err := loadPolicyPendingStrict(p)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		for _, name := range hosts {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			e := pf.Hosts[name]
			e.Host = name
			if layers {
				e.Layers = true
				e.LayersGen++
			}
			if lockdown != nil {
				v := *lockdown
				e.Lockdown = &v
				e.LockdownGen++
			}
			e.UpdatedAt = now
			pf.Hosts[name] = e
		}
		return savePolicyPending(ctx, p, pf)
	})
}

// ClearPolicyPending removes cleared flags for hostName from policy-pending.json
// under an exclusive lock.
func ClearPolicyPending(hostName string, clearedLayers, clearedLockdown bool) error {
	return DefaultStore().ClearPolicyPending(context.Background(), hostName, clearedLayers, clearedLockdown)
}

// ClearPolicyPending removes cleared flags for hostName under s, serialized
// with an exclusive lock.
func (s *Store) ClearPolicyPending(ctx context.Context, hostName string, clearedLayers, clearedLockdown bool) error {
	return s.clearPolicyPendingCond(ctx, hostName, clearedLayers, false, 0, clearedLockdown, false, 0)
}

// ClearPolicyPendingIfGen clears hostName's pending layer and/or lockdown flags
// only while their recorded generation matches what the caller delivered, so a
// newer concurrent pending update is never erased.
func (s *Store) ClearPolicyPendingIfGen(ctx context.Context, hostName string, clearedLayers bool, layersGen uint64, clearedLockdown bool, lockdownGen uint64) error {
	return s.clearPolicyPendingCond(ctx, hostName, clearedLayers, true, layersGen, clearedLockdown, true, lockdownGen)
}

func (s *Store) clearPolicyPendingCond(ctx context.Context, hostName string, clearedLayers, checkLayersGen bool, layersGen uint64, clearedLockdown, checkLockdownGen bool, lockdownGen uint64) error {
	p := s.PolicyPendingPath()
	return withPolicyStateLock(ctx, p, func() error {
		pf, err := loadPolicyPendingStrict(p)
		if err != nil {
			return err
		}
		e, ok := pf.Hosts[hostName]
		if !ok {
			return nil
		}
		changed := false
		if clearedLayers && e.Layers && (!checkLayersGen || e.LayersGen == layersGen) {
			e.Layers = false
			changed = true
		}
		if clearedLockdown && e.Lockdown != nil && (!checkLockdownGen || e.LockdownGen == lockdownGen) {
			e.Lockdown = nil
			changed = true
		}
		if !changed {
			return nil
		}
		if !e.Layers && e.Lockdown == nil {
			delete(pf.Hosts, hostName)
		} else {
			e.UpdatedAt = s.now().UTC()
			pf.Hosts[hostName] = e
		}
		return savePolicyPending(ctx, p, pf)
	})
}

func savePolicyPending(ctx context.Context, p string, pf PolicyPendingFile) error {
	if len(pf.Hosts) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
		return nil
	}
	return writeStateJSON(ctx, p, pf)
}

func writeStateJSON(ctx context.Context, path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	data = append(data, '\n')
	return writePrivateAtomicContext(ctx, path, data)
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
// recorded LayersHash differs from the local laptop policy files, returning
// any layer-building error instead of treating invalid sessions as undrifted.
func SessionPolicyDrifted(s Settings, h *Host, sess Session) (bool, error) {
	if !IsRunningWalledPrimary(sess) || sess.LayersHash == "" {
		return false, nil
	}
	_, _, localHash, err := SessionConfigLayers(s, h, sess)
	if err != nil {
		return false, err
	}
	if localHash == "" {
		return false, nil
	}
	return localHash != sess.LayersHash, nil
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
