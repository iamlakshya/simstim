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

// resolveWalledPolicy merges a.Layers (or synthesises a canonical LayerAll from
// flat walledSettings when a.Layers is empty) via internal/grant and produces
// the initial PolicyTOML for the egress process.
func resolveWalledPolicy(a NewArgs, sessionName, agentKind string, ws walledSettings) (resolvedWalledPolicy, error) {
	lockedDown := HostLockdownEnabled()
	inLayers := cloneLayers(a.Layers)
	synthesised := len(inLayers) == 0
	if synthesised {
		preset := string(egress.PresetOpen)
		if ws.preset != "" {
			preset = ws.preset
		}
		inLayers = []api.Layer{layerFromWalledSettings(api.LayerAll, preset, ws, a.Decoys)}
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
	tomlDoc := buildEgressTOMLWithDefaults(pol, sessionName, agentKind)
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

func flatOverridesLayer(base *api.Policy, a NewArgs, ws walledSettings) (api.Layer, bool) {
	var sb api.LayerSandbox
	var nw api.LayerNetwork
	hasSB, hasNW := false, false
	if strings.TrimSpace(a.Preset) != "" && ws.preset != base.Sandbox.Preset {
		sb.Preset, hasSB = ws.preset, true
	}
	if strings.TrimSpace(a.PackageManagers) != "" && ws.pkgLevel != base.Sandbox.PackageManagers {
		sb.PackageManagers, hasSB = ws.pkgLevel, true
	}
	if a.Decoys != nil && (base.Sandbox.Decoys == nil || *base.Sandbox.Decoys != *a.Decoys) {
		sb.Decoys, hasSB = cloneBoolPtrHost(a.Decoys), true
	}
	if strings.TrimSpace(a.NetworkUnknown) != "" && ws.unknown != base.Network.Unknown {
		nw.Unknown, hasNW = ws.unknown, true
	}
	if strings.TrimSpace(a.MinReleaseAge) != "" && ws.minAge != base.Network.MinReleaseAge {
		nw.MinReleaseAge, hasNW = ws.minAge, true
	}
	if a.ModelBudget > 0 && (base.Network.ModelBudget == nil || *base.Network.ModelBudget != ws.modelBudget) {
		v := ws.modelBudget
		nw.ModelBudget, hasNW = &v, true
	}
	if strings.TrimSpace(a.UploadBudget) != "" && ws.uploadBudget != base.Network.UploadBudget {
		nw.UploadBudget, hasNW = ws.uploadBudget, true
	}
	if strings.TrimSpace(a.NetworkHold) != "" && ws.hold != base.Network.Hold {
		nw.Hold, hasNW = ws.hold, true
	}
	if strings.TrimSpace(a.NetworkAskOpen) != "" && ws.askOpen != base.Network.AskOpen {
		nw.AskOpen, hasNW = ws.askOpen, true
	}
	if a.NetworkLAN != nil && (base.Network.LAN == nil || *base.Network.LAN != *ws.lan) {
		nw.LAN, hasNW = cloneBoolPtrHost(ws.lan), true
	}
	for _, target := range ws.allow {
		if !slices.Contains(base.Network.Allow, target) {
			nw.Allow, hasNW = append(nw.Allow, target), true
		}
	}
	for _, target := range ws.deny {
		if !slices.Contains(base.Network.Deny, target) {
			nw.Deny, hasNW = append(nw.Deny, target), true
		}
	}
	for _, repo := range ws.push {
		if !slices.Contains(base.Network.Push, repo) {
			nw.Push, hasNW = append(nw.Push, repo), true
		}
	}
	for host, tools := range ws.modelTools {
		for _, tool := range tools {
			if !slices.Contains(base.Network.ModelTools[host], tool) {
				if nw.ModelTools == nil {
					nw.ModelTools = map[string][]string{}
				}
				nw.ModelTools[host] = append(nw.ModelTools[host], tool)
				hasNW = true
			}
		}
	}
	cl, hasCL := diffClassifierOverride(base.Classifier, ws.classifier)
	if !hasSB && !hasNW && !hasCL {
		return api.Layer{}, false
	}
	layer := api.Layer{Kind: api.LayerSession}
	if hasSB {
		layer.Sandbox = &sb
	}
	if hasNW {
		layer.Network = &nw
	}
	if hasCL {
		layer.Classifier = cl
	}
	return layer, true
}

func diffClassifierOverride(base api.LayerClassifier, cfg *api.ClassifierConfig) (*api.LayerClassifier, bool) {
	if cfg == nil {
		return nil, false
	}
	var out api.LayerClassifier
	has := false
	set := func(dst *string, cur, val string) {
		if val != "" && val != cur {
			*dst, has = val, true
		}
	}
	set(&out.Judge, base.Judge, cfg.Judge)
	set(&out.Endpoint, base.Endpoint, cfg.Endpoint)
	set(&out.Model, base.Model, cfg.Model)
	set(&out.Key, base.Key, cfg.Key)
	set(&out.Command, base.Command, cfg.Command)
	set(&out.Unsure, base.Unsure, cfg.Unsure)
	set(&out.MaxScope, base.MaxScope, cfg.MaxScope)
	set(&out.Timeout, base.Timeout, cfg.Timeout)
	set(&out.Popularity, base.Popularity, cfg.Popularity)
	if cfg.Rate > 0 && (base.Rate == nil || *base.Rate != cfg.Rate) {
		r := cfg.Rate
		out.Rate, has = &r, true
	}
	if cfg.RDAP != nil && (base.RDAP == nil || *base.RDAP != *cfg.RDAP) {
		out.RDAP, has = cloneBoolPtrHost(cfg.RDAP), true
	}
	if !has {
		return nil, false
	}
	return &out, true
}

func appendSessionOverrideLayer(layers []api.Layer, ov api.Layer) []api.Layer {
	out := cloneLayers(layers)
	for i := range out {
		if out[i].Kind == api.LayerLockdown {
			return slices.Insert(out, i, ov)
		}
	}
	return append(out, ov)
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
	pol, err := mergeManifestLayers(m, m.Layers)
	if err != nil {
		return m.Wall.PolicyTOML
	}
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
		if pol, err := mergeManifestLayers(m, m.Layers); err == nil {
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

	pol, err := mergeManifestLayers(m, layers)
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
	pol, err := mergeManifestLayers(m, layers)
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
