package host

import (
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
)

type resolvedWalledPolicy struct {
	layers         []api.Layer
	policy         *api.Policy
	preset         string
	unknown        string
	lan            *bool
	decoys         *bool
	idleStop       string
	idleKeepMemory *bool
	pkgLevel       string
	minAge         string
	modelBudget    int64
	uploadBudget   string
	hold           string
	askOpen        string
	classifierKey  string
	policyTOML     string
}

// resolveWalledPolicy merges a.Layers (or synthesises a canonical LayerAll from
// flat walledSettings when a.Layers is empty) via internal/grant and produces
// the initial PolicyTOML for the egress process.
func resolveWalledPolicy(a NewArgs, sessionName, agentKind string, ws walledSettings) (resolvedWalledPolicy, error) {
	rpol, err := mergeWalledPolicy(a, ws)
	if err != nil {
		return resolvedWalledPolicy{}, err
	}
	return finalizeWalledPolicyTOML(rpol, sessionName, agentKind)
}

// mergeWalledPolicy merges and validates policy layers, overrides, locks and
// classifier settings without requiring the final session name, so callers can
// classify secrets and reject bad or locked policies before side effects such
// as image pulls or worktree creation.
func mergeWalledPolicy(a NewArgs, ws walledSettings) (resolvedWalledPolicy, error) {
	lockedDown := HostLockdownEnabled()
	inLayers := cloneLayers(a.Layers)
	synthesised := len(inLayers) == 0
	if synthesised {
		preset := string(egress.PresetOpen)
		if ws.preset != "" {
			preset = ws.preset
		}
		layer := layerFromWalledSettings(api.LayerAll, preset, ws, a.Decoys)
		applyFlatMicroVMSandbox(layer.Sandbox, a)
		inLayers = []api.Layer{layer}
	}
	hadLockdown := grant.HasLockdownLayer(inLayers)
	pol, err := mergeHostLayersWithFloor(inLayers, a.WallFloor, a.Downgrade)
	if err != nil {
		return resolvedWalledPolicy{}, mapMergePolicyError(err)
	}
	needsRemerge := false
	if !synthesised {
		if ov, ok := flatOverridesLayer(pol, a, ws); ok {
			inLayers = appendSessionOverrideLayer(inLayers, ov)
			needsRemerge = true
		}
	}
	if lockedDown && !hadLockdown {
		inLayers = append(inLayers, grant.LockdownLayer())
		needsRemerge = true
	}
	if needsRemerge {
		pol, err = mergeHostLayersWithFloor(inLayers, a.WallFloor, a.Downgrade)
		if err != nil {
			return resolvedWalledPolicy{}, mapMergePolicyError(err)
		}
	}
	if err := finalizeMergedClassifier(pol); err != nil {
		return resolvedWalledPolicy{}, err
	}
	preset := pol.Sandbox.Preset
	if preset == "" {
		preset = string(egress.PresetOpen)
	}
	lan := pol.Network.LAN
	if lan == nil {
		lan = ws.lan
	}
	modelBudget := ws.modelBudget
	if pol.Network.ModelBudget != nil {
		modelBudget = *pol.Network.ModelBudget
	}
	decoys, derr := resolveMergedDecoysWithLock(pol, a.Decoys)
	if derr != nil {
		return resolvedWalledPolicy{}, derr
	}
	idleStop, ierr := normalizeMergedIdleStop(pol.Sandbox.IdleStop, ws.idleStop)
	if ierr != nil {
		return resolvedWalledPolicy{}, ierr
	}
	idleKeepMemory := cloneBoolPtrHost(pol.Sandbox.IdleKeepMemory)
	if idleKeepMemory == nil {
		idleKeepMemory = cloneBoolPtrHost(ws.idleKeepMemory)
	}
	rpol := resolvedWalledPolicy{
		layers:         pol.Layers,
		policy:         pol,
		preset:         preset,
		unknown:        pol.Network.Unknown,
		lan:            lan,
		decoys:         decoys,
		idleStop:       idleStop,
		idleKeepMemory: idleKeepMemory,
		pkgLevel:       fallbackString(pol.Sandbox.PackageManagers, ws.pkgLevel),
		minAge:         fallbackString(pol.Network.MinReleaseAge, ws.minAge),
		modelBudget:    modelBudget,
		uploadBudget:   fallbackString(pol.Network.UploadBudget, ws.uploadBudget),
		hold:           fallbackString(pol.Network.Hold, ws.hold),
		askOpen:        fallbackString(pol.Network.AskOpen, ws.askOpen),
		classifierKey:  fallbackString(pol.Classifier.Key, ws.classifierKey()),
	}
	return finalizeWalledPolicyTOML(rpol, "", "")
}

func finalizeWalledPolicyTOML(rpol resolvedWalledPolicy, sessionName, agentKind string) (resolvedWalledPolicy, error) {
	tomlDoc := buildEgressTOMLWithDefaults(rpol.policy, sessionName, agentKind)
	if _, perr := egress.ParsePolicy([]byte(tomlDoc)); perr != nil {
		return resolvedWalledPolicy{}, UserError("bad_policy", perr.Error(), "Check the network allow and deny rules in config.toml.")
	}
	rpol.policyTOML = tomlDoc
	return rpol, nil
}

func normalizeMergedIdleStop(merged, fallback string) (string, error) {
	raw := strings.TrimSpace(merged)
	if raw == "" {
		return fallback, nil
	}
	d, err := ParseIdleStop(raw)
	if err != nil {
		return "", UserError("bad_idle_stop", err.Error(), "Set [sandbox] idle_stop to a duration of 1m or more (such as 30m or 2h), or never.")
	}
	if d <= 0 {
		return "", nil
	}
	return raw, nil
}

func mapMergePolicyError(err error) error {
	if ple, ok := grant.IsPolicyLocked(err); ok {
		return UserError("policy_locked", ple.Message, ple.Hint)
	}
	return UserError("bad_policy", err.Error(), "Check config.toml and hosts.toml with config check.")
}

func buildEgressTOMLWithDefaults(pol *api.Policy, sessionName, agentKind string) string {
	cp := *pol
	if cp.Sandbox.PackageManagers == "" {
		cp.Sandbox.PackageManagers = api.DefaultPackageManagers
	}
	if cp.Network.MinReleaseAge == "" {
		cp.Network.MinReleaseAge = api.DefaultMinReleaseAge
	}
	if cp.Network.UploadBudget == "" {
		cp.Network.UploadBudget = api.DefaultUploadBudget
	}
	if cp.Network.Hold == "" {
		cp.Network.Hold = api.DefaultNetworkHold
	}
	if cp.Network.AskOpen == "" {
		cp.Network.AskOpen = api.DefaultNetworkAskOpen
	}
	return grant.BuildEgressTOML(&cp, sessionName, agentKind)
}

// RebuildPolicyTOML re-merges m.Layers (dropping expired --for rules) and
// returns fresh PolicyTOML for the egress process on supervisor start/restart.
// Merge failures are returned rather than falling back to cached PolicyTOML.
func RebuildPolicyTOML(m *Manifest) (string, error) {
	if m == nil || m.Wall == nil {
		return "", nil
	}
	if len(m.Layers) == 0 {
		return m.Wall.PolicyTOML, nil
	}
	pol, err := mergeManifestLayers(m, m.Layers)
	if err != nil {
		return "", mapMergePolicyError(err)
	}
	return buildManifestPolicyTOML(m, pol), nil
}

func buildManifestPolicyTOML(m *Manifest, pol *api.Policy) string {
	sessionLabel := m.ID
	if m.Name != "" {
		sessionLabel = m.Name
	}
	return buildEgressTOMLWithDefaults(pol, sessionLabel, m.Agent.Kind)
}

func mergeManifestLayers(m *Manifest, layers []api.Layer) (*api.Policy, error) {
	floor := ""
	downgrade := false
	if m != nil && m.Wall != nil {
		floor = m.Wall.Floor
		downgrade = m.Wall.DowngradedFrom != ""
	}
	return mergeHostLayersWithFloor(layers, floor, downgrade)
}

// PolicySnapshotFromManifest returns a merged PolicySnapshot built directly
// from the trusted manifest (for stopped sandboxes and tests without egress).
// Merge failures are returned rather than concealing corrupt or lock-violating
// policy layers.
func PolicySnapshotFromManifest(m *Manifest) (api.PolicySnapshot, error) {
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		RefusalLimit: api.HoldRefusalLimit,
	}
	return EnrichPolicySnapshot(snap, m)
}

// EnrichPolicySnapshot overlays manifest layers, locks, value sources and
// originating layer labels onto a PolicySnapshot returned by egress or built
// from disk (isolation spec 8.2, 10.7). It returns an error when m.Layers fail
// to merge rather than concealing corrupt or lock-violating policy layers.
func EnrichPolicySnapshot(snap api.PolicySnapshot, m *Manifest) (api.PolicySnapshot, error) {
	if snap.Version == 0 {
		snap.Version = api.PolicySnapshotVersion
	}
	if snap.Revision == 0 {
		snap.Revision = 1
	}
	if m == nil {
		return snap, nil
	}
	if m.Name != "" {
		snap.Session = m.Name
	} else if snap.Session == "" {
		snap.Session = m.ID
	}
	snap.Agent = m.Agent.Kind
	snap.RepoSections = slices.Clone(m.RepoSections)
	if m.Wall != nil {
		snap.Level = m.Wall.Level
		if snap.Preset == "" {
			snap.Preset = m.Wall.Preset
		}
		if snap.Unknown == "" {
			snap.Unknown = m.Wall.Unknown
		}
		if snap.Hold == "" {
			snap.Hold = m.Wall.Hold
		}
		if snap.AskOpen == "" {
			snap.AskOpen = m.Wall.AskOpen
		}
		snap.Profile = m.Wall.Profile
		snap.Repo = m.Wall.Repo
	}
	pol, err := mergedPolicyForManifest(m)
	if err != nil {
		return snap, mapMergePolicyError(err)
	}
	if pol == nil {
		return snap, nil
	}
	snap.Layers = slices.Clone(pol.Layers)
	snap.Locks = slices.Clone(pol.Locks)
	snap.ValueSources = pol.ValueSources
	snap.LockedKeys = pol.LockedKeys
	snap.Policy = pol
	if snap.Preset == "" {
		snap.Preset = pol.Sandbox.Preset
	}
	if snap.Unknown == "" {
		snap.Unknown = pol.Network.Unknown
	}
	snap.Rules = mergeSnapshotRulesWithLayers(snap.Rules, pol)
	return snap, nil
}

func mergedPolicyForManifest(m *Manifest) (*api.Policy, error) {
	if m == nil {
		return nil, nil
	}
	if len(m.Layers) > 0 {
		pol, err := mergeManifestLayers(m, m.Layers)
		if err != nil {
			return nil, err
		}
		return pol, nil
	}
	if m.Policy != nil {
		return m.Policy, nil
	}
	if m.Wall != nil {
		layers, err := seedLayersFromWall(m)
		if err != nil {
			return nil, err
		}
		if len(layers) > 0 {
			return mergeManifestLayers(m, layers)
		}
	}
	return nil, nil
}

type mergedRuleOrigins struct {
	locks map[string]api.Rule
	rules map[string]api.Rule
}

func indexMergedRuleOrigins(pol *api.Policy) mergedRuleOrigins {
	out := mergedRuleOrigins{
		locks: make(map[string]api.Rule, len(pol.Locks)),
		rules: make(map[string]api.Rule, len(pol.Rules)),
	}
	for _, lr := range pol.Locks {
		out.locks[lockOriginKey(lr.Door, lr.Target)] = lr
	}
	for _, r := range pol.Rules {
		if r.Once || r.ExpiresAt != nil || len(r.Tools) > 0 {
			continue
		}
		if r.Door != string(api.DoorNet) && r.Door != string(api.DoorPush) {
			continue
		}
		k := ruleOriginKey(r.Door, r.Action, r.Target)
		if prev, ok := out.rules[k]; !ok || grant.LayerOrder(r.Layer) >= grant.LayerOrder(prev.Layer) {
			out.rules[k] = r
		}
	}
	return out
}

func (m mergedRuleOrigins) lock(door, target string) (api.Rule, bool) {
	r, ok := m.locks[lockOriginKey(door, target)]
	return r, ok
}

func (m mergedRuleOrigins) permanent(door, action, target string) (api.Rule, bool) {
	r, ok := m.rules[ruleOriginKey(door, action, target)]
	return r, ok
}

func normalizeOriginDoor(door string) string {
	if door == "" {
		return string(api.DoorNet)
	}
	return door
}

func lockOriginKey(door, target string) string {
	return normalizeOriginDoor(door) + "|" + strings.ToLower(strings.TrimSpace(target))
}

func ruleOriginKey(door, action, target string) string {
	return normalizeOriginDoor(door) + "|" + action + "|" + strings.ToLower(strings.TrimSpace(target))
}

func mergeSnapshotRulesWithLayers(live []api.PolicyRule, pol *api.Policy) []api.PolicyRule {
	if pol == nil {
		return live
	}
	if len(live) == 0 {
		return policyRulesFromMerged(pol)
	}
	// Map target+action from merged config/session layers so rules loaded into
	// egress via PolicyTOML report their true originating layer (all, host:...,
	// repo:..., profile:..., session, lock:...) rather than generic "session".
	origins := indexMergedRuleOrigins(pol)
	out := make([]api.PolicyRule, 0, len(live))
	for _, r := range live {
		rDoor := normalizeOriginDoor(r.Door)
		switch {
		case r.Layer == "lock":
			if lr, ok := origins.lock(rDoor, r.Target); ok {
				r.ID = lr.ID
				r.Layer = "lock:" + grant.LayerLabel(lr.Layer, lr.LayerName)
			}
		case r.Layer == "session" && r.Once == 0 && r.ExpiresAt == nil && len(r.Tools) == 0:
			if mr, ok := origins.permanent(rDoor, r.Action, r.Target); ok {
				r.ID = mr.ID
				r.Layer = grant.LayerLabel(mr.Layer, mr.LayerName)
				r.Removable = mr.Layer == api.LayerSession
			}
		case r.Layer == "session" && len(r.Tools) > 0:
			r.Layer, r.Removable = modelToolOrigin(pol.Layers, r.Target)
		}
		out = append(out, r)
	}
	return appendNonEgressRules(out, pol)
}

func policyRulesFromMerged(pol *api.Policy) []api.PolicyRule {
	now := time.Now()
	out := make([]api.PolicyRule, 0, len(pol.Locks)+len(pol.Rules))
	for _, lr := range pol.Locks {
		out = append(out, api.PolicyRule{
			ID:        lr.ID,
			Action:    lr.Action,
			Door:      lr.Door,
			Target:    lr.Target,
			Layer:     "lock:" + grant.LayerLabel(lr.Layer, lr.LayerName),
			Removable: false,
		})
	}
	for _, r := range pol.Rules {
		if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			continue
		}
		once := 0
		if r.Once {
			once = 1
		}
		out = append(out, api.PolicyRule{
			ID:        r.ID,
			Action:    r.Action,
			Door:      r.Door,
			Target:    r.Target,
			Layer:     grant.LayerLabel(r.Layer, r.LayerName),
			Once:      once,
			ExpiresAt: r.ExpiresAt,
			Tools:     slices.Clone(r.Tools),
			Removable: r.Layer == api.LayerSession,
		})
	}
	return appendModelToolPolicyRules(out, pol)
}
