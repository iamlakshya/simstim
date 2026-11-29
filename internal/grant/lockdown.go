package grant

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

// LayerOrder returns the canonical precedence rank of kind (spec 8.2):
// builtin(1) < all(2) < host(3) < repo(4) < repo_file(5) < profile(6) < session(7) < lockdown(8).
func LayerOrder(kind api.LayerKind) int {
	switch kind {
	case api.LayerBuiltin:
		return 1
	case api.LayerAll:
		return 2
	case api.LayerHost:
		return 3
	case api.LayerRepo:
		return 4
	case api.LayerRepoFile:
		return 5
	case api.LayerProfile:
		return 6
	case api.LayerSession:
		return 7
	case api.LayerLockdown:
		return 8
	default:
		return 0
	}
}

// LockdownLayer returns the canonical lockdown policy layer (isolation spec 8.8
// step 4): preset = "locked", network.unknown = "deny", network.lan = false.
func LockdownLayer() api.Layer {
	lanFalse := false
	return api.Layer{
		Kind:    api.LayerLockdown,
		Sandbox: &api.LayerSandbox{Preset: "locked"},
		Network: &api.LayerNetwork{Unknown: "deny", LAN: &lanFalse},
	}
}

// HasLockdownLayer reports whether layers contains an active lockdown layer.
func HasLockdownLayer(layers []api.Layer) bool {
	for _, l := range layers {
		if l.Kind == api.LayerLockdown {
			return true
		}
	}
	return false
}

// IsConfigLayer reports whether kind is one of the laptop-file config layers
// carried by policy.replace and covered by LayersHash (isolation spec 8.8):
// all, host, repo or profile.
func IsConfigLayer(kind api.LayerKind) bool {
	switch kind {
	case api.LayerAll, api.LayerHost, api.LayerRepo, api.LayerProfile:
		return true
	default:
		return false
	}
}

// ReplaceConfigLayers replaces the config layers (all, host, repo, profile) in
// existing with configLayers while preserving builtin, repo_file, session and
// lockdown layers. When lockdown is non-nil, true ensures a lockdown layer is
// present and false removes it.
func ReplaceConfigLayers(existing, configLayers []api.Layer, lockdown *bool) []api.Layer {
	out := make([]api.Layer, 0, len(existing)+len(configLayers)+1)
	for _, l := range configLayers {
		if IsConfigLayer(l.Kind) {
			out = append(out, l)
		}
	}
	hadLockdown := false
	for _, l := range existing {
		if IsConfigLayer(l.Kind) {
			continue
		}
		if l.Kind == api.LayerLockdown {
			hadLockdown = true
			if lockdown != nil && !*lockdown {
				continue
			}
		}
		out = append(out, l)
	}
	if lockdown != nil && *lockdown && !hadLockdown {
		out = append(out, LockdownLayer())
	}
	slices.SortStableFunc(out, func(a, b api.Layer) int {
		return LayerOrder(a.Kind) - LayerOrder(b.Kind)
	})
	return out
}

// applyLockdownLayer enforces isolation spec 8.8 step 4:
//   - forces sandbox.preset = "locked", network.unknown = "deny", network.lan = false
//   - pauses every allow rule in the session layer (while keeping session denies
//     and broader-layer rules in force)
//   - overrides even locked values so lockdown can never be blocked by [lock].
func applyLockdownLayer(p *api.Policy, allRules *[]api.Rule) {
	p.Sandbox.Preset = "locked"
	p.ValueSources["sandbox.preset"] = "lockdown"
	p.Network.Unknown = "deny"
	p.ValueSources["network.unknown"] = "lockdown"
	lanFalse := false
	p.Network.LAN = &lanFalse
	p.ValueSources["network.lan"] = "lockdown"

	kept := make([]api.Rule, 0, len(*allRules))
	for _, r := range *allRules {
		if r.Layer == api.LayerSession && r.Action == "allow" {
			continue
		}
		kept = append(kept, r)
	}
	*allRules = kept

	// Rebuild ModelTools without session-layer tool grants so session allows are paused.
	if len(p.Network.ModelTools) > 0 {
		rebuilt := map[string][]string{}
		for _, l := range p.Layers {
			if l.Kind == api.LayerSession || l.Kind == api.LayerLockdown || l.Network == nil {
				continue
			}
			for host, tools := range l.Network.ModelTools {
				for _, t := range tools {
					if !slices.Contains(rebuilt[host], t) {
						rebuilt[host] = append(rebuilt[host], t)
					}
				}
			}
		}
		if len(rebuilt) == 0 {
			p.Network.ModelTools = nil
		} else {
			p.Network.ModelTools = rebuilt
		}
	}
}
