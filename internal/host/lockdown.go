package host

import (
	"encoding/json"
	"errors"
	"fmt"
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

// HostLockdownEnabled reports whether host-wide lockdown is currently active on
// this host (StateDir()/lockdown.json exists with enabled=true).
func HostLockdownEnabled() bool {
	p := paths.LockdownFile()
	if p == "" {
		return false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	var rec hostLockdownRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return true // fail closed if lockdown file exists but was truncated
	}
	return rec.Enabled
}

// SetHostLockdown writes or removes StateDir()/lockdown.json atomically.
func SetHostLockdown(enable bool) error {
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
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return UserError("write", "cannot write lockdown file: "+err.Error(), "Check disk space and permissions on the host.")
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return UserError("write", "cannot save lockdown file: "+err.Error(), "Check permissions on the host state folder.")
	}
	return nil
}

// ApplyHostLockdown persists host-wide lockdown state in StateDir()/lockdown.json
// and applies or lifts the lockdown layer on every running and stopped primary
// walled sandbox on this host (isolation spec 8.8 step 4).
func ApplyHostLockdown(enable bool) (api.PolicyLockdownResult, error) {
	if err := SetHostLockdown(enable); err != nil {
		return api.PolicyLockdownResult{}, err
	}
	res := api.PolicyLockdownResult{Enabled: enable}
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, UserError("read", "cannot list sessions on host: "+err.Error(), "Check the host state folder.")
	}
	for _, ent := range entries {
		if !ent.IsDir() || !validID(ent.Name()) {
			continue
		}
		m, merr := LoadManifest(ent.Name())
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
		if err := syncStoppedManifestLockdown(m.ID, enable); err != nil {
			res.Failed = append(res.Failed, m.ID)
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

func syncStoppedManifestLockdown(id string, enable bool) error {
	unlock, err := lockSession(id)
	if err != nil {
		return err
	}
	m, merr := LoadManifest(id)
	if merr != nil || m.SandboxOf != "" || !isWalled(m) {
		unlock()
		return nil
	}
	if alive(m.ID) {
		unlock()
		en := enable
		_, rerr := HolderRequest(m.ID, api.OpPolicyReplace, api.PolicyReplaceArgs{
			ID:       m.ID,
			Lockdown: &en,
		}, 5*time.Second)
		return rerr
	}
	defer unlock()
	changed, err := SyncManifestLockdown(m, enable)
	if err != nil || !changed {
		return err
	}
	return m.Save()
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
	var out []string
	if nextPol.Sandbox.Wall != "" && nextPol.Sandbox.Wall != "auto" && nextPol.Sandbox.Wall != m.Wall.Level {
		out = append(out, "sandbox.wall="+nextPol.Sandbox.Wall)
	}
	if nextPol.Sandbox.Image != "" && nextPol.Sandbox.Image != "default" && nextPol.Sandbox.Image != m.Wall.ImageRef {
		out = append(out, "sandbox.image="+nextPol.Sandbox.Image)
	}
	if nextPol.Sandbox.System != "" && m.Wall.System != "" && nextPol.Sandbox.System != m.Wall.System {
		out = append(out, "sandbox.system="+nextPol.Sandbox.System)
	}
	if nextPol.Sandbox.PackageManagers != "" && m.Wall.PackageManagers != "" && nextPol.Sandbox.PackageManagers != m.Wall.PackageManagers {
		out = append(out, "sandbox.package_managers="+nextPol.Sandbox.PackageManagers)
	}
	if prevPol == nil {
		return out
	}
	if nextPol.Sandbox.Memory != prevPol.Sandbox.Memory && nextPol.Sandbox.Memory != "" {
		out = append(out, "sandbox.memory="+nextPol.Sandbox.Memory)
	}
	if nextPol.Sandbox.DiskMax != prevPol.Sandbox.DiskMax && nextPol.Sandbox.DiskMax != "" {
		out = append(out, "sandbox.disk_max="+nextPol.Sandbox.DiskMax)
	}
	if !equalIntPtr(nextPol.Sandbox.CPUs, prevPol.Sandbox.CPUs) && nextPol.Sandbox.CPUs != nil {
		out = append(out, fmt.Sprintf("sandbox.cpus=%d", *nextPol.Sandbox.CPUs))
	}
	if nextPol.Sandbox.Paste != prevPol.Sandbox.Paste && nextPol.Sandbox.Paste != "" {
		out = append(out, "sandbox.paste="+nextPol.Sandbox.Paste)
	}
	if !slices.Equal(nextPol.Sandbox.Mounts, prevPol.Sandbox.Mounts) {
		out = append(out, "sandbox.mounts")
	}
	if !slices.Equal(nextPol.Sandbox.Secrets, prevPol.Sandbox.Secrets) {
		out = append(out, "sandbox.secrets")
	}
	if !slices.Equal(nextPol.Sandbox.SSHKeys, prevPol.Sandbox.SSHKeys) {
		out = append(out, "sandbox.ssh_keys")
	}
	if prevD, nextD := boolPtrOrDefault(prevPol.Sandbox.Decoys, true), boolPtrOrDefault(nextPol.Sandbox.Decoys, true); prevD != nextD {
		out = append(out, fmt.Sprintf("sandbox.decoys=%t", nextD))
	}
	return out
}

func boolPtrOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func equalIntPtr(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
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
	b, _ := json.Marshal(in)
	var out []api.Layer
	_ = json.Unmarshal(b, &out)
	return out
}

func mergeHostLayers(layers []api.Layer) (*api.Policy, error) {
	return grant.Merge(layers, grant.MergeOptions{
		AcceptedProposals: approvedRepoFileAllows(layers),
		Now:               time.Now(),
	})
}
