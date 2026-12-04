package host

import (
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

func flatOverridesLayer(base *api.Policy, a NewArgs, ws walledSettings) (api.Layer, bool) {
	sb, hasSB := diffSandboxOverrides(base.Sandbox, a, ws)
	nw, hasNW := diffNetworkOverrides(base.Network, a, ws)
	cl, hasCL := diffClassifierOverride(base.Classifier, a.Classifier, ws.classifier)
	if !hasSB && !hasNW && !hasCL {
		return api.Layer{}, false
	}
	return api.Layer{
		Kind:       api.LayerSession,
		Sandbox:    sb,
		Network:    nw,
		Classifier: cl,
	}, true
}

func applyFlatMicroVMSandbox(sb *api.LayerSandbox, a NewArgs) {
	if sb == nil {
		return
	}
	if a.Sudo {
		v := true
		sb.Sudo = &v
	}
	if a.Docker {
		v := true
		sb.Docker = &v
	}
	if a.KeepSystem {
		sb.System = "keep"
	}
	if a.Checkpoints != nil {
		cp := *a.Checkpoints
		sb.Checkpoints = &cp
	}
}

func diffSandboxOverrides(base api.LayerSandbox, a NewArgs, ws walledSettings) (*api.LayerSandbox, bool) {
	var sb api.LayerSandbox
	has := false
	if strings.TrimSpace(a.Preset) != "" && ws.preset != base.Preset {
		sb.Preset, has = ws.preset, true
	}
	if strings.TrimSpace(a.PackageManagers) != "" && ws.pkgLevel != base.PackageManagers {
		sb.PackageManagers, has = ws.pkgLevel, true
	}
	if rawIdle := strings.TrimSpace(a.IdleStop); rawIdle != "" && rawIdle != strings.TrimSpace(base.IdleStop) {
		sb.IdleStop, has = rawIdle, true
	}
	if a.IdleKeepMemory != nil && (base.IdleKeepMemory == nil || *base.IdleKeepMemory != *a.IdleKeepMemory) {
		sb.IdleKeepMemory, has = cloneBoolPtrHost(a.IdleKeepMemory), true
	}
	if a.Decoys != nil && (base.Decoys == nil || *base.Decoys != *a.Decoys) {
		sb.Decoys, has = cloneBoolPtrHost(a.Decoys), true
	}
	if a.Sudo && (base.Sudo == nil || !*base.Sudo) {
		v := true
		sb.Sudo, has = &v, true
	}
	if a.Docker && (base.Docker == nil || !*base.Docker) {
		v := true
		sb.Docker, has = &v, true
	}
	if a.KeepSystem && !strings.EqualFold(base.System, "keep") {
		sb.System, has = "keep", true
	}
	if a.Checkpoints != nil && (base.Checkpoints == nil || *base.Checkpoints != *a.Checkpoints) {
		cp := *a.Checkpoints
		sb.Checkpoints, has = &cp, true
	}
	if !has {
		return nil, false
	}
	return &sb, true
}

func diffNetworkOverrides(base api.LayerNetwork, a NewArgs, ws walledSettings) (*api.LayerNetwork, bool) {
	var nw api.LayerNetwork
	has := false
	setStr := func(dst *string, explicit, val, cur string) {
		if strings.TrimSpace(explicit) != "" && val != cur {
			*dst, has = val, true
		}
	}
	setStr(&nw.Unknown, a.NetworkUnknown, ws.unknown, base.Unknown)
	setStr(&nw.MinReleaseAge, a.MinReleaseAge, ws.minAge, base.MinReleaseAge)
	setStr(&nw.UploadBudget, a.UploadBudget, ws.uploadBudget, base.UploadBudget)
	setStr(&nw.Hold, a.NetworkHold, ws.hold, base.Hold)
	setStr(&nw.AskOpen, a.NetworkAskOpen, ws.askOpen, base.AskOpen)
	if a.ModelBudget > 0 && (base.ModelBudget == nil || *base.ModelBudget != ws.modelBudget) {
		v := ws.modelBudget
		nw.ModelBudget, has = &v, true
	}
	if a.NetworkLAN != nil && (base.LAN == nil || *base.LAN != *ws.lan) {
		nw.LAN, has = cloneBoolPtrHost(ws.lan), true
	}
	nw.Allow = appendMissingStrings(nw.Allow, base.Allow, ws.allow, &has)
	nw.Deny = appendMissingStrings(nw.Deny, base.Deny, ws.deny, &has)
	nw.Push = appendMissingStrings(nw.Push, base.Push, ws.push, &has)
	nw.ModelTools = diffModelToolOverrides(base.ModelTools, ws.modelTools, &has)
	if !has {
		return nil, false
	}
	return &nw, true
}

func appendMissingStrings(dst, base, candidates []string, changed *bool) []string {
	for _, item := range candidates {
		if !slices.Contains(base, item) {
			dst = append(dst, item)
			*changed = true
		}
	}
	return dst
}

func diffModelToolOverrides(base, extra map[string][]string, changed *bool) map[string][]string {
	var out map[string][]string
	for host, tools := range extra {
		for _, tool := range tools {
			if !slices.Contains(base[host], tool) {
				if out == nil {
					out = map[string][]string{}
				}
				out[host] = append(out[host], tool)
				*changed = true
			}
		}
	}
	return out
}

func diffClassifierOverride(base api.LayerClassifier, raw, norm *api.ClassifierConfig) (*api.LayerClassifier, bool) {
	if raw == nil {
		return nil, false
	}
	if norm == nil {
		norm = raw
	}
	var out api.LayerClassifier
	has := false
	set := func(dst *string, cur, explicit, val string) {
		if strings.TrimSpace(explicit) != "" && val != "" && val != cur {
			*dst, has = val, true
		}
	}
	set(&out.Judge, base.Judge, raw.Judge, norm.Judge)
	set(&out.Endpoint, base.Endpoint, raw.Endpoint, norm.Endpoint)
	set(&out.Model, base.Model, raw.Model, norm.Model)
	set(&out.Key, base.Key, raw.Key, norm.Key)
	set(&out.Command, base.Command, raw.Command, norm.Command)
	set(&out.Unsure, base.Unsure, raw.Unsure, norm.Unsure)
	set(&out.MaxScope, base.MaxScope, raw.MaxScope, norm.MaxScope)
	set(&out.Timeout, base.Timeout, raw.Timeout, norm.Timeout)
	set(&out.Popularity, base.Popularity, raw.Popularity, norm.Popularity)
	if raw.Rate > 0 && (base.Rate == nil || *base.Rate != norm.Rate) {
		r := norm.Rate
		out.Rate, has = &r, true
	}
	if raw.RDAP != nil && (base.RDAP == nil || *base.RDAP != *raw.RDAP) {
		out.RDAP, has = cloneBoolPtrHost(raw.RDAP), true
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

func finalizeMergedClassifier(pol *api.Policy) error {
	if pol == nil {
		return nil
	}
	cfg := classifierConfigFromLayer(pol.Classifier)
	requireComplete := pol.Network.Unknown == "classify"
	if !requireComplete && cfg.IsZero() {
		return nil
	}
	valid, err := api.ValidateClassifierConfig(cfg, requireComplete)
	if err != nil {
		msg, hint := splitTryHint(err, api.ClassifierJudgeHint)
		return UserError("classifier_invalid", msg, hint)
	}
	pol.Classifier = *layerClassifierFromConfig(&valid)
	return nil
}

func classifierConfigFromLayer(c api.LayerClassifier) api.ClassifierConfig {
	out := api.ClassifierConfig{
		Judge:      c.Judge,
		Endpoint:   c.Endpoint,
		Model:      c.Model,
		Key:        c.Key,
		Command:    c.Command,
		Unsure:     c.Unsure,
		MaxScope:   c.MaxScope,
		Timeout:    c.Timeout,
		RDAP:       cloneBoolPtrHost(c.RDAP),
		Popularity: c.Popularity,
	}
	if c.Rate != nil {
		out.Rate = *c.Rate
	}
	return out
}
