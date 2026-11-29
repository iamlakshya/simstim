// Package grant implements policy layers, precedence merging, locks, target
// validation and rule decisions (isolation spec 8.2).
package grant

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// RuleID returns the deterministic rule ID specified in isolation spec 8.2:
// "g" followed by the first 6 lower-case base32 characters of the SHA-256 over
// layer kind, layer name, action, door, target and mode, one per line.
func RuleID(layer api.LayerKind, layerName, action, door, target, mode string) string {
	if door == "" {
		door = string(api.DoorNet)
	}
	return api.PolicyRuleID(
		string(layer),
		layerName,
		strings.ToLower(strings.TrimSpace(action)),
		strings.ToLower(strings.TrimSpace(door)),
		strings.TrimSpace(target),
		strings.TrimSpace(mode),
	)
}

// FillRuleID computes and assigns r.ID when empty, ensuring default door "net".
func FillRuleID(r api.Rule) api.Rule {
	if r.Door == "" {
		r.Door = string(api.DoorNet)
	}
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.Door = strings.ToLower(strings.TrimSpace(r.Door))
	r.Target = strings.TrimSpace(r.Target)
	r.Mode = strings.TrimSpace(r.Mode)
	if r.ID == "" {
		r.ID = RuleID(r.Layer, r.LayerName, r.Action, r.Door, r.Target, r.Mode)
	}
	return r
}

// LayerLabel formats a layer's human-readable origin label (e.g. "all",
// "host:box", "repo:github.com/acme/api", "profile:untrusted", "session").
func LayerLabel(kind api.LayerKind, name string) string {
	switch kind {
	case api.LayerBuiltin:
		if name != "" {
			return "built-in:" + name
		}
		return "built-in"
	case api.LayerAll:
		return "all"
	case api.LayerSession:
		if name != "" {
			return "session:" + name
		}
		return "session"
	case api.LayerLockdown:
		return "lockdown"
	default:
		if name != "" {
			return string(kind) + ":" + name
		}
		return string(kind)
	}
}

// NormalizeLayerRules deduplicates equal rules within one layer and sorts them
// by their deterministic IDs (spec 8.2), so repeated reads produce identical
// rule lists and hashes.
func NormalizeLayerRules(layer api.Layer) []api.Rule {
	var raw []api.Rule
	if layer.Network != nil {
		for _, t := range layer.Network.Deny {
			raw = append(raw, api.Rule{
				Action:    "deny",
				Door:      string(api.DoorNet),
				Target:    t,
				Layer:     layer.Kind,
				LayerName: layer.Name,
			})
		}
		for _, t := range layer.Network.Allow {
			raw = append(raw, api.Rule{
				Action:    "allow",
				Door:      string(api.DoorNet),
				Target:    t,
				Layer:     layer.Kind,
				LayerName: layer.Name,
			})
		}
		for _, t := range layer.Network.Push {
			raw = append(raw, api.Rule{
				Action:    "allow",
				Door:      string(api.DoorPush),
				Target:    t,
				Layer:     layer.Kind,
				LayerName: layer.Name,
			})
		}
	}
	for _, r := range layer.Rules {
		cp := r
		if cp.Layer == "" {
			cp.Layer = layer.Kind
		}
		if cp.LayerName == "" {
			cp.LayerName = layer.Name
		}
		raw = append(raw, cp)
	}
	return dedupAndSortRules(raw)
}

func dedupAndSortRules(in []api.Rule) []api.Rule {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]int, len(in))
	out := make([]api.Rule, 0, len(in))
	for _, r := range in {
		nr := FillRuleID(r)
		// Key by deterministic ID plus lifetime flags so a live --once or --for
		// rule keeps its lifetime metadata when replacing a duplicate.
		if idx, ok := seen[nr.ID]; ok {
			if nr.Once || nr.ExpiresAt != nil || nr.Locked || len(nr.Tools) > 0 {
				out[idx] = nr
			}
			continue
		}
		seen[nr.ID] = len(out)
		out = append(out, nr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Target < out[j].Target
	})
	return out
}

// LayersHash returns the hex SHA-256 of the config layers (all, host, repo,
// profile, with their locks) encoded as Go JSON (isolation spec 8.8 step 2).
// Built-in, repo_file, session and lockdown layers are excluded.
func LayersHash(layers []api.Layer) string {
	var cfg []api.Layer
	for _, l := range layers {
		switch l.Kind {
		case api.LayerAll, api.LayerHost, api.LayerRepo, api.LayerProfile:
			cp := l
			cp.Rules = NormalizeLayerRules(l)
			// Rules already hold the deduplicated, ID-sorted network allows and
			// denies; clear raw Network.Allow/Deny on the hashed copy so order
			// or duplicates in source TOML never change the layer hash (spec 8.2).
			if cp.Network != nil {
				nw := *cp.Network
				nw.Allow = nil
				nw.Deny = nil
				nw.Push = nil
				cp.Network = &nw
			}
			cfg = append(cfg, cp)
		default:
			// Excluded from config-layer hash per spec 8.8 step 2.
		}
	}
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
