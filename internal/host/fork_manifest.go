package host

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/paths"
)

func cloneManifestForFork(parent *Manifest, childID, childName string, childArgv []string, why string, now time.Time) *Manifest {
	m := &Manifest{
		Schema:       1,
		ID:           childID,
		Name:         childName,
		CreatedAt:    now,
		UpdatedAt:    now,
		HostVersion:  parent.HostVersion,
		Cwd:          parent.Cwd,
		Env:          rewriteForkEnv(parent.Env, childID, childName, parent.Wall),
		Term:         parent.Term,
		Limits:       parent.Limits,
		Run:          Runtime{Socket: paths.Socket(childID), BootID: BootID()},
		Status:       Status{State: StateStarting, Since: now, Reason: "forking: " + why},
		Restart:      parent.Restart,
		SetupHook:    parent.SetupHook,
		ResumeHook:   parent.ResumeHook,
		StopHook:     parent.StopHook,
		SetupHash:    parent.SetupHash,
		Secrets:      slices.Clone(parent.Secrets),
		Agents:       parent.Agents,
		HostName:     parent.HostName,
		SandboxName:  childName,
		CopyIn:       slices.Clone(parent.CopyIn),
		SeedRepos:    rewriteForkSeedRepos(parent.SeedRepos, parent.ID, childID),
		LeftOnLaptop: slices.Clone(parent.LeftOnLaptop),
		ForkOf:       parent.ID,
		ForkOfName:   parent.Name,
		ForkPending:  true,
		Task:         parent.Task,
		SeedHeads:    maps.Clone(parent.SeedHeads),
		Pulled:       slices.Clone(parent.Pulled),
		RepoSections: slices.Clone(parent.RepoSections),
		Agent: AgentInfo{
			Kind:         parent.Agent.Kind,
			Argv:         slices.Clone(childArgv),
			Command:      slices.Clone(parent.Agent.Command),
			ResumeArgv:   slices.Clone(parent.Agent.ResumeArgv),
			ForkArgv:     slices.Clone(parent.Agent.ForkArgv),
			ContinueArgv: slices.Clone(parent.Agent.ContinueArgv),
			Hooks:        slices.Clone(parent.Agent.Hooks),
			Inline:       slices.Clone(parent.Agent.Inline),
		},
	}
	m.Limits.Declared = 0 // filled by admitSandbox
	if parent.Image != nil {
		cp := *parent.Image
		m.Image = &cp
	}
	if parent.Wall != nil {
		cloneWallForFork(parent, childID, m, now)
	}
	if len(parent.Layers) > 0 {
		ApplyForkPolicyLayers(m, parent.Layers)
	} else if parent.Policy != nil {
		m.Policy = clonePolicy(parent.Policy)
	}
	return m
}

// applyForkLimits applies optional --memory and --cpus overrides onto a forked
// child manifest while defaulting omitted dimensions to the source session's
// limits. An explicit positive memory override keeps the requested size so
// admission refuses sizes that do not fit rather than shrinking them.
func applyForkLimits(child, parent *Manifest, memMax int64, cpus int) {
	child.Limits = parent.Limits
	child.Limits.Declared = 0 // filled by admitSandbox
	switch {
	case memMax > 0:
		child.Limits.MemoryAsked = memMax
		child.Limits.MemoryMax = memMax
	case memMax < 0:
		child.Limits.MemoryAsked = 0
		child.Limits.MemoryMax = resolveSessionLimits(0, 0, parent.Limits.DiskMax, parent.Agent.Kind, true).MemoryMax
	}
	switch {
	case cpus > 0:
		child.Limits.CPUsAsked = cpus
		child.Limits.CPUs = cpus
	case cpus < 0:
		child.Limits.CPUsAsked = 0
		child.Limits.CPUs = resolveSessionLimits(0, 0, parent.Limits.DiskMax, parent.Agent.Kind, true).CPUs
	}
}

func cloneWallForFork(parent *Manifest, childID string, m *Manifest, now time.Time) {
	w := cloneWallRecord(parent.Wall)
	w.At = now
	w.MemoryKept = false
	w.Slot = ""
	parentSess := paths.SessionDir(parent.ID)
	childSess := paths.SessionDir(childID)
	for i := range w.ExtraRW {
		w.ExtraRW[i].Source = rewriteSessionSubpath(w.ExtraRW[i].Source, parentSess, childSess)
	}
	for i := range w.ExtraRO {
		w.ExtraRO[i].Source = rewriteSessionSubpath(w.ExtraRO[i].Source, parentSess, childSess)
	}
	if !isMicroVM(parent) {
		rewriteNonMicroVMWorkspace(parent.ID, childID, w, m)
	}
	m.Wall = w
	if w.ModelBudget > 0 {
		m.Usage = &api.SessionUsage{Budget: w.ModelBudget}
	}
}

func rewriteNonMicroVMWorkspace(parentID, childID string, w *WallRecord, m *Manifest) {
	parentWorkBase := paths.WorkDir(parentID)
	childWorkBase := paths.WorkDir(childID)
	if isPathWithin(w.WorkspaceHost, parentWorkBase) {
		w.WorkspaceHost = rewriteSessionSubpath(w.WorkspaceHost, parentWorkBase, childWorkBase)
	} else {
		w.WorkspaceHost = childWorkBase
	}
	if w.Driver != "plain" {
		return
	}
	oldGuest := w.WorkspaceGuest
	w.WorkspaceGuest = w.WorkspaceHost
	m.Cwd = w.WorkspaceHost
	if oldGuest != "" && oldGuest != w.WorkspaceGuest && len(m.SeedHeads) > 0 {
		if sha, ok := m.SeedHeads[oldGuest]; ok {
			delete(m.SeedHeads, oldGuest)
			m.SeedHeads[w.WorkspaceGuest] = sha
		}
	}
}

func cloneWallRecord(w *WallRecord) *WallRecord {
	cp := *w
	cp.MirrorCleanDirs = slices.Clone(w.MirrorCleanDirs)
	cp.StateDirs = slices.Clone(w.StateDirs)
	cp.CacheDirs = slices.Clone(w.CacheDirs)
	cp.ExtraRO = slices.Clone(w.ExtraRO)
	cp.ExtraRW = slices.Clone(w.ExtraRW)
	cp.SandboxEnv = maps.Clone(w.SandboxEnv)
	cp.BoundSecrets = slices.Clone(w.BoundSecrets)
	cp.ExposedSecrets = slices.Clone(w.ExposedSecrets)
	cp.SSHKeys = slices.Clone(w.SSHKeys)
	cp.RuntimeFiles = slices.Clone(w.RuntimeFiles)
	cp.RuntimeAssets = slices.Clone(w.RuntimeAssets)
	cp.Keep = slices.Clone(w.Keep)
	cp.ExtraAgents = slices.Clone(w.ExtraAgents)
	if w.NetworkLAN != nil {
		v := *w.NetworkLAN
		cp.NetworkLAN = &v
	}
	if w.Decoys != nil {
		v := *w.Decoys
		cp.Decoys = &v
	}
	if w.IdleKeepMemory != nil {
		v := *w.IdleKeepMemory
		cp.IdleKeepMemory = &v
	}
	return &cp
}

func rewriteForkEnv(base []string, childID, childName string, w *WallRecord) []string {
	sessKey := brand.Env("SESSION")
	sandboxKey := brand.Env("SANDBOX")
	out := make([]string, 0, len(base)+2)
	seenSess, seenSandbox := false, false
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		switch k {
		case sessKey:
			out = append(out, sessKey+"="+childID)
			seenSess = true
		case sandboxKey:
			out = append(out, sandboxKey+"="+childName)
			seenSandbox = true
		case "BROWSER":
			if w != nil && w.Driver == "plain" {
				out = append(out, "BROWSER="+filepath.Join(paths.GuestRuntimeDir(childID), "browser"))
			} else {
				out = append(out, kv)
			}
		default:
			out = append(out, kv)
		}
	}
	if !seenSess {
		out = append(out, sessKey+"="+childID)
	}
	if !seenSandbox && childName != "" {
		out = append(out, sandboxKey+"="+childName)
	}
	return out
}

func rewriteForkSeedRepos(repos []api.SeedRepoRecord, parentID, childID string) []api.SeedRepoRecord {
	if len(repos) == 0 {
		return nil
	}
	oldPrefix := brand.Name + "/" + parentID + "/"
	newPrefix := brand.Name + "/" + childID + "/"
	parentSess := paths.SessionDir(parentID)
	childSess := paths.SessionDir(childID)
	out := make([]api.SeedRepoRecord, len(repos))
	for i, r := range repos {
		if rest, ok := strings.CutPrefix(r.Branch, oldPrefix); ok {
			r.Branch = newPrefix + rest
		}
		r.Dir = rewriteSessionSubpath(r.Dir, parentSess, childSess)
		out[i] = r
	}
	return out
}

// CloneLayersForFork deep-copies policy layers for a forked child, preserving
// locks, profiles and lower layers while filtering single-use (--once) and
// already-expired (--for) rules from the session layer (isolation spec 6.5).
func CloneLayersForFork(in []api.Layer, now time.Time) []api.Layer {
	out := cloneLayers(in)
	for i := range out {
		if out[i].Kind != api.LayerSession || len(out[i].Rules) == 0 {
			continue
		}
		kept := make([]api.Rule, 0, len(out[i].Rules))
		for _, r := range out[i].Rules {
			if r.Once || (r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)) {
				continue
			}
			kept = append(kept, r)
		}
		out[i].Rules = kept
	}
	return out
}

// MergeLiveSessionRulesIntoLayers returns a fork-safe copy of layers augmented
// with any active, non-once, non-expired session-layer grants reported by a
// running parent's egress process (for example hold approvals not yet written
// to the parent manifest). Returns nil when layers is empty.
func MergeLiveSessionRulesIntoLayers(layers []api.Layer, live []api.PolicyRule, now time.Time) []api.Layer {
	if len(layers) == 0 {
		return nil
	}
	out := CloneLayersForFork(layers, now)
	if len(live) == 0 {
		return out
	}
	sessIdx := ensureSessionLayer(&out)
	if !appendLiveSessionRules(&out[sessIdx], live, now) {
		return out
	}
	if _, err := mergeHostLayers(out); err != nil {
		return CloneLayersForFork(layers, now)
	}
	return out
}

func ensureSessionLayer(layers *[]api.Layer) int {
	for i := range *layers {
		if (*layers)[i].Kind == api.LayerSession {
			return i
		}
	}
	*layers = append(*layers, api.Layer{Kind: api.LayerSession})
	return len(*layers) - 1
}

func appendLiveSessionRules(sess *api.Layer, live []api.PolicyRule, now time.Time) bool {
	seen := map[string]bool{}
	for _, existing := range grant.NormalizeLayerRules(*sess) {
		seen[forkRuleKey(existing.Door, existing.Action, existing.Target, existing.Mode)] = true
	}
	added := false
	for _, r := range live {
		if r.Layer != "session" || r.Once > 0 || (r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)) {
			continue
		}
		door := r.Door
		if door == "" {
			door = api.DefaultPolicyDoor
		}
		mode := ""
		if len(r.Tools) > 0 {
			mode = "tools=" + strings.Join(r.Tools, ",")
		}
		key := forkRuleKey(door, r.Action, r.Target, mode)
		if seen[key] {
			continue
		}
		seen[key] = true
		sess.Rules = append(sess.Rules, grant.FillRuleID(api.Rule{
			Action:    r.Action,
			Door:      door,
			Target:    r.Target,
			Mode:      mode,
			Layer:     api.LayerSession,
			ExpiresAt: r.ExpiresAt,
			Tools:     slices.Clone(r.Tools),
		}))
		added = true
	}
	return added
}

func forkRuleKey(door, action, target, mode string) string {
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	return door + "|" + strings.ToLower(action) + "|" + strings.ToLower(strings.TrimSpace(target)) + "|" + mode
}

// ApplyForkPolicyLayers installs fork-safe layers onto m, re-merges m.Policy
// and rebuilds m.Wall.PolicyTOML so supervisor.initEgress() and policy ls see
// identical effective policy on cold start.
func ApplyForkPolicyLayers(m *Manifest, layers []api.Layer) {
	if m == nil || len(layers) == 0 {
		return
	}
	filtered := CloneLayersForFork(layers, time.Now())
	m.Layers = filtered
	if pol, err := mergeManifestLayers(m, filtered); err == nil {
		m.Layers = pol.Layers
		m.Policy = pol
		if m.Wall != nil && pol.Sandbox.Preset != "" {
			m.Wall.Preset = pol.Sandbox.Preset
		}
	}
	if tomlDoc, err := RebuildPolicyTOML(m); err == nil && m.Wall != nil && tomlDoc != "" {
		m.Wall.PolicyTOML = tomlDoc
	}
}

func clonePolicy(in *api.Policy) *api.Policy {
	if in == nil {
		return nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	var out api.Policy
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return &out
}
