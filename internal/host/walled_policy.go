package host

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
)

type resolvedWalledPolicy struct {
	layers        []api.Layer
	policy        *api.Policy
	preset        string
	unknown       string
	lan           *bool
	decoys        *bool
	pkgLevel      string
	minAge        string
	modelBudget   int64
	uploadBudget  string
	hold          string
	askOpen       string
	classifierKey string
	policyTOML    string
}

// resolveWalledPolicy merges a.Layers (when provided) via internal/grant and
// produces the initial PolicyTOML for the egress process. When a.Layers is
// empty (older callers/tests), it preserves the legacy buildSessionPolicyTOML path.
func resolveWalledPolicy(a NewArgs, sessionName, agentKind string, ws walledSettings) (resolvedWalledPolicy, error) {
	lockedDown := HostLockdownEnabled()
	if len(a.Layers) == 0 && !lockedDown {
		preset := string(egress.PresetOpen)
		if ws.preset != "" {
			preset = ws.preset
		}
		return resolvedWalledPolicy{
			preset:        preset,
			unknown:       ws.unknown,
			lan:           ws.lan,
			decoys:        resolveMergedDecoys(nil, a.Decoys),
			pkgLevel:      ws.pkgLevel,
			minAge:        ws.minAge,
			modelBudget:   ws.modelBudget,
			uploadBudget:  ws.uploadBudget,
			hold:          ws.hold,
			askOpen:       ws.askOpen,
			classifierKey: ws.classifierKey(),
			policyTOML:    buildSessionPolicyTOML(preset, ws),
		}, nil
	}
	inLayers := cloneLayers(a.Layers)
	if len(inLayers) == 0 {
		preset := string(egress.PresetOpen)
		if ws.preset != "" {
			preset = ws.preset
		}
		inLayers = []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: preset},
			Network: &api.LayerNetwork{
				Unknown:       ws.unknown,
				LAN:           ws.lan,
				Hold:          ws.hold,
				AskOpen:       ws.askOpen,
				UploadBudget:  ws.uploadBudget,
				MinReleaseAge: ws.minAge,
			},
		}}
	}
	if lockedDown && !grant.HasLockdownLayer(inLayers) {
		inLayers = append(inLayers, grant.LockdownLayer())
	}
	pol, err := mergeHostLayersWithFloor(inLayers, a.WallFloor, a.Downgrade)
	if err != nil {
		if ple, ok := grant.IsPolicyLocked(err); ok {
			return resolvedWalledPolicy{}, UserError("policy_locked", ple.Message, ple.Hint)
		}
		return resolvedWalledPolicy{}, UserError("bad_policy", err.Error(), "Check config.toml and hosts.toml with config check.")
	}
	if !lockedDown {
		syncWalledSettingsIntoPolicy(pol, a, ws)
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
	tomlDoc := grant.BuildEgressTOML(pol, sessionName, agentKind)
	if _, perr := egress.ParsePolicy([]byte(tomlDoc)); perr != nil {
		return resolvedWalledPolicy{}, UserError("bad_policy", perr.Error(), "Check the network allow and deny rules in config.toml.")
	}
	return resolvedWalledPolicy{
		layers:        pol.Layers,
		policy:        pol,
		preset:        preset,
		unknown:       pol.Network.Unknown,
		lan:           lan,
		decoys:        decoys,
		pkgLevel:      fallbackString(pol.Sandbox.PackageManagers, ws.pkgLevel),
		minAge:        fallbackString(pol.Network.MinReleaseAge, ws.minAge),
		modelBudget:   modelBudget,
		uploadBudget:  fallbackString(pol.Network.UploadBudget, ws.uploadBudget),
		hold:          fallbackString(pol.Network.Hold, ws.hold),
		askOpen:       fallbackString(pol.Network.AskOpen, ws.askOpen),
		classifierKey: fallbackString(pol.Classifier.Key, ws.classifierKey()),
		policyTOML:    tomlDoc,
	}, nil
}

func syncWalledSettingsIntoPolicy(pol *api.Policy, a NewArgs, ws walledSettings) {
	syncWalledString(&pol.Sandbox.PackageManagers, a.PackageManagers, ws.pkgLevel)
	syncWalledString(&pol.Network.MinReleaseAge, a.MinReleaseAge, ws.minAge)
	if ws.modelBudget > 0 && (a.ModelBudget > 0 || pol.Network.ModelBudget == nil) {
		v := ws.modelBudget
		pol.Network.ModelBudget = &v
	}
	syncWalledString(&pol.Network.UploadBudget, a.UploadBudget, ws.uploadBudget)
	syncWalledString(&pol.Network.Hold, a.NetworkHold, ws.hold)
	syncWalledString(&pol.Network.AskOpen, a.NetworkAskOpen, ws.askOpen)
	if ws.lan != nil && (a.NetworkLAN != nil || pol.Network.LAN == nil) {
		v := *ws.lan
		pol.Network.LAN = &v
	}
	if ws.classifier != nil {
		syncWalledClassifier(&pol.Classifier, *ws.classifier)
	}
	syncWalledPushAndTools(pol, ws)
}

func syncWalledPushAndTools(pol *api.Policy, ws walledSettings) {
	for _, repo := range ws.push {
		if !slices.Contains(pol.Network.Push, repo) {
			pol.Network.Push = append(pol.Network.Push, repo)
		}
	}
	if len(ws.modelTools) == 0 {
		return
	}
	if pol.Network.ModelTools == nil {
		pol.Network.ModelTools = make(map[string][]string, len(ws.modelTools))
	}
	for host, tools := range ws.modelTools {
		for _, tool := range tools {
			if !slices.Contains(pol.Network.ModelTools[host], tool) {
				pol.Network.ModelTools[host] = append(pol.Network.ModelTools[host], tool)
			}
		}
	}
}

// RebuildPolicyTOML re-merges m.Layers (dropping expired --for rules) and
// returns fresh PolicyTOML for the egress process on supervisor start/restart.
func RebuildPolicyTOML(m *Manifest) string {
	if m == nil || m.Wall == nil {
		return ""
	}
	if len(m.Layers) == 0 {
		return m.Wall.PolicyTOML
	}
	pol, err := mergeHostLayersWithFloor(m.Layers, m.Wall.Floor, m.Wall.DowngradedFrom != "")
	if err != nil {
		return m.Wall.PolicyTOML
	}
	if !grant.HasLockdownLayer(m.Layers) {
		syncWalledSettingsIntoPolicy(pol, NewArgs{}, walledSettings{
			pkgLevel:     m.Wall.PackageManagers,
			minAge:       m.Wall.MinReleaseAge,
			modelBudget:  m.Wall.ModelBudget,
			uploadBudget: m.Wall.UploadBudget,
			hold:         m.Wall.Hold,
			askOpen:      m.Wall.AskOpen,
			lan:          m.Wall.NetworkLAN,
		})
	}
	sessionLabel := m.ID
	if m.Name != "" {
		sessionLabel = m.Name
	}
	return grant.BuildEgressTOML(pol, sessionLabel, m.Agent.Kind)
}

// PolicySnapshotFromManifest returns a merged PolicySnapshot built directly
// from the trusted manifest (for stopped sandboxes and tests without egress).
func PolicySnapshotFromManifest(m *Manifest) api.PolicySnapshot {
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		RefusalLimit: api.HoldRefusalLimit,
	}
	return EnrichPolicySnapshot(snap, m)
}

// EnrichPolicySnapshot overlays manifest layers, locks, value sources and
// originating layer labels onto a PolicySnapshot returned by egress or built
// from disk (isolation spec 8.2, 10.7).
func EnrichPolicySnapshot(snap api.PolicySnapshot, m *Manifest) api.PolicySnapshot {
	if snap.Version == 0 {
		snap.Version = api.PolicySnapshotVersion
	}
	if snap.Revision == 0 {
		snap.Revision = 1
	}
	if m == nil {
		return snap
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
	pol := mergedPolicyForManifest(m)
	if pol == nil {
		return snap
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
	return snap
}

func mergedPolicyForManifest(m *Manifest) *api.Policy {
	if len(m.Layers) > 0 {
		if pol, err := mergeHostLayers(m.Layers); err == nil {
			return pol
		}
	}
	return m.Policy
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
	byKey := map[string]api.Rule{}
	for _, lr := range pol.Locks {
		byKey["lock|"+strings.ToLower(lr.Target)] = lr
	}
	for _, r := range pol.Rules {
		if r.Door != string(api.DoorNet) && r.Door != string(api.DoorPush) {
			continue
		}
		k := r.Door + "|" + r.Action + "|" + strings.ToLower(r.Target)
		if prev, ok := byKey[k]; !ok || grant.LayerOrder(r.Layer) >= grant.LayerOrder(prev.Layer) {
			byKey[k] = r
		}
	}
	out := make([]api.PolicyRule, 0, len(live))
	for _, r := range live {
		rDoor := r.Door
		if rDoor == "" {
			rDoor = string(api.DoorNet)
		}
		if r.Layer == "lock" {
			if lr, ok := byKey["lock|"+strings.ToLower(r.Target)]; ok {
				r.ID = lr.ID
				r.Layer = "lock:" + grant.LayerLabel(lr.Layer, lr.LayerName)
			}
		} else if r.Layer == "session" && r.Once == 0 && r.ExpiresAt == nil && len(r.Tools) == 0 {
			if mr, ok := byKey[rDoor+"|"+r.Action+"|"+strings.ToLower(r.Target)]; ok {
				r.ID = mr.ID
				r.Layer = grant.LayerLabel(mr.Layer, mr.LayerName)
				r.Removable = mr.Layer == api.LayerSession
			}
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
			Removable: r.Layer == api.LayerSession,
		})
	}
	return out
}

// ApplySessionRuleToManifest validates a session-layer rule, checks locks,
// appends it to m.Layers' session layer, updates m.Policy and m.Wall.PolicyTOML,
// and returns the rule and new PolicyTOML.
func ApplySessionRuleToManifest(m *Manifest, a api.PolicyAddArgs) (api.PolicyRule, string, error) {
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "allow"
	}
	if action != "allow" && action != "deny" {
		return api.PolicyRule{}, "", UserError("bad_request", fmt.Sprintf("invalid rule action %q", a.Action), "Use allow or deny.")
	}
	door := strings.ToLower(strings.TrimSpace(a.Door))
	if door == "" {
		door = string(api.DoorNet)
	}
	chk, err := grant.CheckDoorTarget(door, a.Target, action == "deny", a.AllowIDN)
	if err != nil {
		if te, ok := grant.IsTargetError(err); ok {
			return api.PolicyRule{}, "", UserError(te.Code, te.Message, te.Hint)
		}
		return api.PolicyRule{}, "", UserError("bad_rule", err.Error(), "Check the rule target and door.")
	}
	mode := strings.TrimSpace(a.Mode)
	if mode == "" && len(a.Tools) > 0 {
		mode = "tools=" + strings.Join(a.Tools, ",")
	}
	rule := grant.FillRuleID(api.Rule{
		Action:    action,
		Door:      door,
		Target:    chk.Canonical,
		Mode:      mode,
		Layer:     api.LayerSession,
		Once:      a.Once,
		ExpiresAt: a.ExpiresAt,
		Source:    a.Source,
		Tools:     slices.Clone(a.Tools),
	})

	layers := cloneLayers(m.Layers)
	if len(layers) == 0 {
		layers = seedLayersFromWall(m)
	}
	sessIdx := -1
	for i := range layers {
		if layers[i].Kind == api.LayerSession {
			sessIdx = i
			break
		}
	}
	if sessIdx < 0 {
		layers = append(layers, api.Layer{Kind: api.LayerSession})
		sessIdx = len(layers) - 1
	}
	layers[sessIdx].Rules = append(layers[sessIdx].Rules, rule)

	pol, err := mergeHostLayers(layers)
	if err != nil {
		if ple, ok := grant.IsPolicyLocked(err); ok {
			return api.PolicyRule{}, "", UserError("policy_locked", ple.Message, ple.Hint)
		}
		return api.PolicyRule{}, "", UserError("bad_policy", err.Error(), "Check the rule.")
	}

	m.Layers = pol.Layers
	m.Policy = pol
	tomlDoc := RebuildPolicyTOML(m)
	if m.Wall != nil && tomlDoc != "" {
		wallCopy := *m.Wall
		wallCopy.PolicyTOML = tomlDoc
		wallCopy.Preset = pol.Sandbox.Preset
		m.Wall = &wallCopy
	}
	once := 0
	if rule.Once {
		once = 1
	}
	return api.PolicyRule{
		ID:        rule.ID,
		Action:    rule.Action,
		Door:      rule.Door,
		Target:    rule.Target,
		Layer:     "session",
		Once:      once,
		ExpiresAt: rule.ExpiresAt,
		Tools:     slices.Clone(rule.Tools),
		Removable: true,
	}, tomlDoc, nil
}

// RemoveSessionRuleFromManifest removes matching session-layer rule(s) by ID or
// target, re-merges m.Layers, and updates m.Policy and m.Wall.PolicyTOML.
func RemoveSessionRuleFromManifest(m *Manifest, idOrTarget string) (api.Rule, string, error) {
	key := strings.TrimSpace(idOrTarget)
	if key == "" {
		return api.Rule{}, "", UserError("bad_request", "rule ID or target is empty", "Pass a rule ID (such as g7k2m4q) or target.")
	}
	layers := cloneLayers(m.Layers)
	removed := 0
	var removedRule api.Rule
	for i := range layers {
		if layers[i].Kind != api.LayerSession {
			continue
		}
		rules := grant.NormalizeLayerRules(layers[i])
		kept := make([]api.Rule, 0, len(rules))
		for _, r := range rules {
			if r.ID == key || strings.EqualFold(r.Target, key) {
				if removed == 0 {
					removedRule = r
				}
				removed++
				continue
			}
			kept = append(kept, r)
		}
		layers[i].Rules = kept
		if layers[i].Network != nil {
			nw := *layers[i].Network
			nw.Allow = nil
			nw.Deny = nil
			layers[i].Network = &nw
		}
	}
	if removed == 0 {
		return api.Rule{}, "", UserError("not_found", fmt.Sprintf("no rule matching %q in session %s", key, m.ID), "List rules with policy ls --in <host>/<session>.")
	}
	pol, err := mergeHostLayers(layers)
	if err != nil {
		return api.Rule{}, "", UserError("bad_policy", err.Error(), "Check the session layers.")
	}
	m.Layers = pol.Layers
	m.Policy = pol
	tomlDoc := RebuildPolicyTOML(m)
	if m.Wall != nil && tomlDoc != "" {
		wallCopy := *m.Wall
		wallCopy.PolicyTOML = tomlDoc
		m.Wall = &wallCopy
	}
	return removedRule, tomlDoc, nil
}
