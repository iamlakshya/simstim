package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// hostLockdownRecord is persisted at StateDir()/lockdown.json on the host so
// new walled sessions started from any laptop receive the lockdown layer
// (isolation spec 8.8 step 4).
type hostLockdownRecord struct {
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}

func lockHostLockdown() (func(), error) {
	p := paths.LockdownFile()
	if p == "" {
		return func() {}, nil
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
		return nil, UserError("write", "cannot create state folder: "+err.Error(), "Check permissions on the host state folder.")
	}
	unlock, err := flockPathWait(context.Background(), p+".lock", 10*time.Second, 20*time.Millisecond, true)
	if err != nil {
		if errors.Is(err, errLockBusy) {
			return nil, UserError("busy", "another host lockdown change is already running", "Wait a moment and try again.")
		}
		return nil, UserError("write", "cannot lock host lockdown state: "+err.Error(), "Check permissions on the host state folder.")
	}
	return unlock, nil
}

// hostLockdownState returns whether host-wide lockdown is active. Only
// os.ErrNotExist means disabled; any other read error or malformed JSON fails
// closed (enabled=true) and returns the underlying error.
func hostLockdownState() (bool, error) {
	p := paths.LockdownFile()
	if p == "" {
		return false, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, fmt.Errorf("read lockdown file %s: %w", p, err)
	}
	var rec hostLockdownRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return true, fmt.Errorf("parse lockdown file %s: %w", p, err)
	}
	return rec.Enabled, nil
}

// HostLockdownEnabled reports whether host-wide lockdown is currently active on
// this host (StateDir()/lockdown.json exists with enabled=true). It fails
// closed (true) on unreadable or corrupt lockdown files.
func HostLockdownEnabled() bool {
	enabled, _ := hostLockdownState()
	return enabled
}

// SetHostLockdown writes or removes StateDir()/lockdown.json atomically under
// the host lockdown lock.
func SetHostLockdown(enable bool) error {
	unlock, err := lockHostLockdown()
	if err != nil {
		return err
	}
	defer unlock()
	return setHostLockdownLocked(enable)
}

func setHostLockdownLocked(enable bool) error {
	p := paths.LockdownFile()
	if !enable {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return UserError("write", "cannot remove "+p+": "+err.Error(), "Check permissions on the host state folder.")
		}
		return nil
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
		return UserError("write", "cannot create state folder: "+err.Error(), "Check permissions on the host state folder.")
	}
	data, err := json.MarshalIndent(hostLockdownRecord{
		Enabled:   true,
		UpdatedAt: time.Now().UTC(),
	}, "", "  ")
	if err != nil {
		return UserError("write", err.Error(), "Try again.")
	}
	if err := writeFileAtomicSync(p, append(data, '\n'), 0o600, true, false); err != nil {
		return UserError("write", "cannot save lockdown file: "+err.Error(), "Check disk space and permissions on the host state folder.")
	}
	return nil
}

// ApplyHostLockdown persists host-wide lockdown state in StateDir()/lockdown.json
// and applies or lifts the lockdown layer on every running and stopped primary
// walled sandbox on this host (isolation spec 8.8 step 4). The persist and
// session-apply steps are serialised under one cross-process lock.
func ApplyHostLockdown(enable bool) (api.PolicyLockdownResult, error) {
	unlock, err := lockHostLockdown()
	if err != nil {
		return api.PolicyLockdownResult{}, err
	}
	defer unlock()

	if err := setHostLockdownLocked(enable); err != nil {
		return api.PolicyLockdownResult{}, err
	}
	res := api.PolicyLockdownResult{Enabled: enable}
	if _, err := os.Stat(paths.SessionsDir()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, UserError("read", "cannot list sessions on host: "+err.Error(), "Check the host state folder.")
	}
	for _, id := range listSessionIDs() {
		m, merr := LoadManifest(id)
		if merr != nil || m.SandboxOf != "" || !isWalled(m) {
			continue
		}
		if alive(m.ID) {
			en := enable
			if _, rerr := HolderRequest(m.ID, api.OpPolicyReplace, api.PolicyReplaceArgs{
				ID:       m.ID,
				Lockdown: &en,
			}, 5*time.Second); rerr != nil {
				res.Failed = append(res.Failed, m.ID)
				continue
			}
			res.Updated = append(res.Updated, m.ID)
			continue
		}
		updated, serr := syncStoppedManifestLockdown(m.ID, enable)
		if serr != nil {
			res.Failed = append(res.Failed, m.ID)
		} else if updated {
			res.Updated = append(res.Updated, m.ID)
		}
	}
	return res, nil
}

// SyncManifestLockdown aligns a stopped walled primary manifest with the host's
// lockdown state (adding or removing LayerLockdown and rebuilding PolicyTOML).
func SyncManifestLockdown(m *Manifest, enable bool) (bool, error) {
	if m == nil || m.SandboxOf != "" || !isWalled(m) {
		return false, nil
	}
	if grant.HasLockdownLayer(m.Layers) == enable {
		return false, nil
	}
	en := enable
	if _, _, err := ReplaceConfigLayersInManifest(m, api.PolicyReplaceArgs{
		ID:       m.ID,
		Lockdown: &en,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func syncStoppedManifestLockdown(id string, enable bool) (bool, error) {
	unlock, err := lockSession(id)
	if err != nil {
		return false, err
	}
	m, merr := LoadManifest(id)
	if merr != nil || m.SandboxOf != "" || !isWalled(m) {
		unlock()
		return false, nil
	}
	if alive(m.ID) {
		unlock()
		en := enable
		_, rerr := HolderRequest(m.ID, api.OpPolicyReplace, api.PolicyReplaceArgs{
			ID:       m.ID,
			Lockdown: &en,
		}, 5*time.Second)
		return rerr == nil, rerr
	}
	defer unlock()
	changed, err := SyncManifestLockdown(m, enable)
	if err != nil || !changed {
		return false, err
	}
	if err := m.Save(); err != nil {
		return false, err
	}
	return true, nil
}

// ReplaceConfigLayersInManifest applies a policy.replace request to a manifest
// snapshot: validates the expected layers hash (CAS), replaces config layers
// while preserving builtin/repo_file/session/lockdown layers, preserves running
// wall/restart-only fields, builds fresh egress PolicyTOML, and reports any
// settings that changed but apply at the next start (isolation spec 8.8).
func ReplaceConfigLayersInManifest(m *Manifest, a api.PolicyReplaceArgs) (nextStart []string, tomlDoc string, err error) {
	if m == nil || m.Wall == nil {
		return nil, "", UserError("not_walled", "network policy applies only to walled sessions", "Start a walled session first.")
	}
	curHash := manifestLayersHash(m)
	if a.ExpectedHash != "" && curHash != a.ExpectedHash {
		data, _ := json.Marshal(map[string]string{"layers_hash": curHash})
		return nil, "", &proto.Error{
			Code:    "hash_mismatch",
			Message: fmt.Sprintf("policy layers hash mismatch on %s: expected %s, current %s", m.ID, shortHash(a.ExpectedHash), shortHash(curHash)),
			Hint:    "Re-read the policy files and resend policy.replace with the current hash.",
			Data:    data,
		}
	}

	prevPol := m.Policy
	existing := cloneLayers(m.Layers)
	if len(existing) == 0 && len(a.Layers) == 0 && a.Lockdown != nil {
		existing = seedLegacyLayersFromWall(m.Wall)
	}
	var cfgLayers []api.Layer
	if len(a.Layers) > 0 {
		cfgLayers = a.Layers
	} else {
		for _, l := range existing {
			if grant.IsConfigLayer(l.Kind) {
				cfgLayers = append(cfgLayers, l)
			}
		}
	}
	nextLayers := grant.ReplaceConfigLayers(existing, cfgLayers, a.Lockdown)

	pol, merr := mergeHostLayersWithFloor(nextLayers, m.Wall.Floor, m.Wall.DowngradedFrom != "")
	if merr != nil {
		if ple, ok := grant.IsPolicyLocked(merr); ok {
			return nil, "", UserError("policy_locked", ple.Message, ple.Hint)
		}
		return nil, "", UserError("bad_policy", merr.Error(), "Check config.toml and hosts.toml with config check.")
	}

	sessionLabel := m.ID
	if m.Name != "" {
		sessionLabel = m.Name
	}
	tomlDoc = grant.BuildEgressTOML(pol, sessionLabel, m.Agent.Kind)
	if _, perr := egress.ParsePolicy([]byte(tomlDoc)); perr != nil {
		return nil, "", UserError("bad_policy", perr.Error(), "Check the network allow and deny rules in config.toml.")
	}

	nextStart = detectNextStartChanges(m, prevPol, pol)
	wallCopy := *m.Wall
	// Keep running Level, Driver, ImageRef, System, PackageManagers, Secrets,
	// SSHKeys untouched; update only live egress-visible fields (spec 8.8 step 1).
	wallCopy.Preset = pol.Sandbox.Preset
	wallCopy.Unknown = pol.Network.Unknown
	wallCopy.NetworkLAN = pol.Network.LAN
	wallCopy.Decoys = pol.Sandbox.Decoys
	wallCopy.MinReleaseAge = pol.Network.MinReleaseAge
	wallCopy.UploadBudget = pol.Network.UploadBudget
	wallCopy.Hold = pol.Network.Hold
	wallCopy.AskOpen = pol.Network.AskOpen
	if pol.Network.ModelBudget != nil {
		wallCopy.ModelBudget = *pol.Network.ModelBudget
		if m.Usage != nil {
			uCopy := m.Usage.Clone()
			uCopy.Budget = *pol.Network.ModelBudget
			m.Usage = uCopy
		} else if *pol.Network.ModelBudget > 0 {
			m.Usage = &api.SessionUsage{Budget: *pol.Network.ModelBudget}
		}
	} else {
		wallCopy.ModelBudget = 0
		if m.Usage != nil {
			uCopy := m.Usage.Clone()
			uCopy.Budget = 0
			m.Usage = uCopy
		}
	}
	wallCopy.PolicyTOML = tomlDoc
	m.Wall = &wallCopy
	m.Layers = pol.Layers
	m.Policy = pol
	if len(a.RepoSections) > 0 {
		m.RepoSections = slices.Clone(a.RepoSections)
	}
	return nextStart, tomlDoc, nil
}

func manifestLayersHash(m *Manifest) string {
	if m == nil {
		return ""
	}
	if m.Policy != nil && m.Policy.LayersHash != "" {
		return m.Policy.LayersHash
	}
	if len(m.Layers) > 0 {
		return grant.LayersHash(m.Layers)
	}
	return ""
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func seedLegacyLayersFromWall(w *WallRecord) []api.Layer {
	if w == nil {
		return nil
	}
	return []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{Preset: w.Preset},
		Network: &api.LayerNetwork{
			Unknown:       w.Unknown,
			LAN:           w.NetworkLAN,
			Hold:          w.Hold,
			AskOpen:       w.AskOpen,
			UploadBudget:  w.UploadBudget,
			MinReleaseAge: w.MinReleaseAge,
		},
	}}
}

func detectNextStartChanges(m *Manifest, prevPol, nextPol *api.Policy) []string {
	if nextPol == nil || m == nil || m.Wall == nil {
		return nil
	}
	changes := grant.DiffNextStartChanges(prevPol, nextPol, grant.RunningWallState{
		Wall:            m.Wall.Level,
		Image:           m.Wall.ImageRef,
		System:          m.Wall.System,
		PackageManagers: m.Wall.PackageManagers,
		FromManifest:    true,
	})
	if len(changes) == 0 {
		return nil
	}
	out := make([]string, 0, len(changes))
	for _, ch := range changes {
		if ch.NewValue != "" {
			out = append(out, ch.Field+"="+ch.NewValue)
		} else {
			out = append(out, ch.Field)
		}
	}
	return out
}

func mergeHostLayersWithFloor(layers []api.Layer, floor string, downgrade bool) (*api.Policy, error) {
	return grant.Merge(layers, grant.MergeOptions{
		Floor:             strings.TrimSpace(floor),
		Downgrade:         downgrade,
		AcceptedProposals: approvedRepoFileAllows(layers),
		Now:               time.Now(),
	})
}

func cloneLayers(in []api.Layer) []api.Layer {
	if len(in) == 0 {
		return nil
	}
	out := make([]api.Layer, len(in))
	for i, l := range in {
		out[i] = api.Layer{
			Kind:       l.Kind,
			Name:       l.Name,
			Sandbox:    cloneLayerSandbox(l.Sandbox),
			Network:    cloneLayerNetwork(l.Network),
			Classifier: cloneLayerClassifier(l.Classifier),
			Lock:       cloneLayerLock(l.Lock),
			Rules:      cloneLayerRules(l.Rules),
		}
	}
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneLayerSandbox(s *api.LayerSandbox) *api.LayerSandbox {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Checkpoints = clonePtr(s.Checkpoints)
	cp.IdleKeepMemory = clonePtr(s.IdleKeepMemory)
	cp.Docker = clonePtr(s.Docker)
	cp.Sudo = clonePtr(s.Sudo)
	cp.Push = clonePtr(s.Push)
	cp.CPUs = clonePtr(s.CPUs)
	cp.KeepCaches = clonePtr(s.KeepCaches)
	cp.Decoys = clonePtr(s.Decoys)
	cp.Host = slices.Clone(s.Host)
	cp.Mounts = slices.Clone(s.Mounts)
	cp.Secrets = slices.Clone(s.Secrets)
	cp.SSHKeys = slices.Clone(s.SSHKeys)
	cp.Include = slices.Clone(s.Include)
	cp.Keep = slices.Clone(s.Keep)
	cp.CopyIn = slices.Clone(s.CopyIn)
	cp.Caches = slices.Clone(s.Caches)
	cp.Env = maps.Clone(s.Env)
	return &cp
}

func cloneLayerNetwork(n *api.LayerNetwork) *api.LayerNetwork {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Allow = slices.Clone(n.Allow)
	cp.Deny = slices.Clone(n.Deny)
	cp.Push = slices.Clone(n.Push)
	cp.LAN = clonePtr(n.LAN)
	cp.ModelBudget = clonePtr(n.ModelBudget)
	if len(n.ModelTools) > 0 {
		cp.ModelTools = make(map[string][]string, len(n.ModelTools))
		for k, v := range n.ModelTools {
			cp.ModelTools[k] = slices.Clone(v)
		}
	} else {
		cp.ModelTools = nil
	}
	return &cp
}

func cloneLayerClassifier(c *api.LayerClassifier) *api.LayerClassifier {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Rate = clonePtr(c.Rate)
	cp.RDAP = clonePtr(c.RDAP)
	return &cp
}

func cloneLayerLock(lk *api.Lock) *api.Lock {
	if lk == nil {
		return nil
	}
	return &api.Lock{
		Sandbox:    cloneLayerSandbox(lk.Sandbox),
		Network:    cloneLayerNetwork(lk.Network),
		Classifier: cloneLayerClassifier(lk.Classifier),
		Deny:       slices.Clone(lk.Deny),
	}
}

func cloneLayerRules(rules []api.Rule) []api.Rule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]api.Rule, len(rules))
	for i, r := range rules {
		cp := r
		cp.ExpiresAt = clonePtr(r.ExpiresAt)
		cp.Tools = slices.Clone(r.Tools)
		out[i] = cp
	}
	return out
}

func mergeHostLayers(layers []api.Layer) (*api.Policy, error) {
	return grant.Merge(layers, grant.MergeOptions{
		AcceptedProposals: approvedRepoFileAllows(layers),
		Now:               time.Now(),
	})
}
