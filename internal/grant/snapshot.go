package grant

import (
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// PolicyFromSnapshot converts a wire PolicySnapshot into an evaluable
// *api.Policy. When snap.Policy is already present it is returned directly;
// otherwise the fallback reconstructs rules and locks without duplicating
// snap.Locks, preserving lock layer provenance and model-tool grants.
func PolicyFromSnapshot(snap api.PolicySnapshot) *api.Policy {
	if snap.Policy != nil {
		return snap.Policy
	}
	pol := &api.Policy{
		Sandbox:      api.LayerSandbox{Wall: snap.Level, Preset: snap.Preset, Profile: snap.Profile},
		Network:      api.LayerNetwork{Unknown: snap.Unknown, LAN: snap.LAN, Hold: snap.Hold, AskOpen: snap.AskOpen},
		Locks:        slices.Clone(snap.Locks),
		ValueSources: snap.ValueSources,
		LockedKeys:   snap.LockedKeys,
		Layers:       snap.Layers,
	}
	hasLocks := len(pol.Locks) > 0
	for _, r := range snap.Rules {
		if r.Layer == "lock" || strings.HasPrefix(r.Layer, "lock:") {
			if hasLocks {
				continue
			}
			rest := strings.TrimPrefix(strings.TrimPrefix(r.Layer, "lock:"), "lock")
			kind, name, _ := strings.Cut(rest, ":")
			lk := api.LayerKind(kind)
			if lk == "" {
				lk = api.LayerAll
			}
			pol.Locks = append(pol.Locks, api.Rule{
				ID:        r.ID,
				Action:    r.Action,
				Door:      r.Door,
				Target:    r.Target,
				Layer:     lk,
				LayerName: name,
				Locked:    true,
				Tools:     slices.Clone(r.Tools),
			})
			continue
		}
		if strings.HasPrefix(r.Layer, "agent:") || strings.HasPrefix(r.Layer, "preset:") || strings.HasPrefix(r.Layer, "built-in:") {
			continue
		}
		kind, name, _ := strings.Cut(r.Layer, ":")
		pol.Rules = append(pol.Rules, api.Rule{
			ID:        r.ID,
			Action:    r.Action,
			Door:      r.Door,
			Target:    r.Target,
			Layer:     api.LayerKind(kind),
			LayerName: name,
			Once:      r.Once > 0,
			ExpiresAt: r.ExpiresAt,
			Tools:     slices.Clone(r.Tools),
		})
	}
	rebuildMergedNetworkLists(pol)
	return pol
}
