package host

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/proto"
)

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
