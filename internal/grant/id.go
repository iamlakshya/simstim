// Package grant implements policy layers, precedence merging, locks, target
// validation and rule decisions (isolation spec 8.2).
package grant

import (
	"cmp"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"slices"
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

type ruleIdentityKey struct {
	layer     api.LayerKind
	layerName string
	action    string
	door      string
	target    string
	mode      string
	locked    bool
}

func ruleKey(r api.Rule) ruleIdentityKey {
	return ruleIdentityKey{
		layer:     r.Layer,
		layerName: r.LayerName,
		action:    r.Action,
		door:      r.Door,
		target:    r.Target,
		mode:      r.Mode,
		locked:    r.Locked,
	}
}

func dedupAndSortRules(in []api.Rule) []api.Rule {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[ruleIdentityKey]int, len(in))
	out := make([]api.Rule, 0, len(in))
	for _, r := range in {
		nr := FillRuleID(r)
		if len(nr.Tools) > 0 {
			nr.Tools = slices.Clone(nr.Tools)
		}
		if nr.ExpiresAt != nil {
			exp := *nr.ExpiresAt
			nr.ExpiresAt = &exp
		}
		key := ruleKey(nr)
		if idx, ok := seen[key]; ok {
			out[idx] = mergeDuplicateRule(out[idx], nr)
			continue
		}
		seen[key] = len(out)
		out = append(out, nr)
	}
	sortRulesDeterministic(out)
	if disambiguateRuleIDs(out) {
		sortRulesDeterministic(out)
	}
	return out
}

func mergeDuplicateRule(prev, next api.Rule) api.Rule {
	merged := prev
	for _, tool := range next.Tools {
		if !slices.Contains(merged.Tools, tool) {
			merged.Tools = append(merged.Tools, tool)
		}
	}
	prevPerm := !prev.Once && prev.ExpiresAt == nil
	nextPerm := !next.Once && next.ExpiresAt == nil
	switch {
	case prevPerm || nextPerm:
		merged.Once = false
		merged.ExpiresAt = nil
		if nextPerm && !prevPerm && next.Source != "" {
			merged.Source = next.Source
		}
	case prev.ExpiresAt != nil && next.ExpiresAt != nil:
		merged.Once = false
		if next.ExpiresAt.After(*prev.ExpiresAt) {
			exp := *next.ExpiresAt
			merged.ExpiresAt = &exp
			if next.Source != "" {
				merged.Source = next.Source
			}
		}
	case next.ExpiresAt != nil:
		merged.Once = false
		exp := *next.ExpiresAt
		merged.ExpiresAt = &exp
		if next.Source != "" {
			merged.Source = next.Source
		}
	case prev.ExpiresAt != nil:
		merged.Once = false
	default:
		merged.Once = true
	}
	if merged.Source == "" && next.Source != "" {
		merged.Source = next.Source
	}
	return merged
}

func sortRulesDeterministic(out []api.Rule) {
	slices.SortFunc(out, func(a, b api.Rule) int {
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Layer, b.Layer); c != 0 {
			return c
		}
		if c := cmp.Compare(a.LayerName, b.LayerName); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Action, b.Action); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Door, b.Door); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Mode, b.Mode); c != 0 {
			return c
		}
		if a.Locked != b.Locked {
			if a.Locked {
				return 1
			}
			return -1
		}
		return 0
	})
}

func fullRuleBase32(r api.Rule) string {
	sum := sha256.Sum256([]byte(
		string(r.Layer) + "\n" + r.LayerName + "\n" + r.Action + "\n" + r.Door + "\n" + r.Target + "\n" + r.Mode,
	))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

// disambiguateRuleIDs detects distinct rules that share a truncated 30-bit rule
// ID and extends only the colliding IDs from their full SHA-256 base32 hash
// until every rule ID in out is unique.
func disambiguateRuleIDs(out []api.Rule) bool {
	if len(out) < 2 {
		return false
	}
	counts := make(map[string]int, len(out))
	for _, r := range out {
		counts[r.ID]++
	}
	changed := false
	for length := 7; length <= 52; length++ {
		hasCollision := false
		for i := range out {
			if counts[out[i].ID] < 2 {
				continue
			}
			hasCollision = true
			enc := fullRuleBase32(out[i])
			out[i].ID = "g" + enc[:min(length, len(enc))]
			changed = true
		}
		if !hasCollision {
			break
		}
		clear(counts)
		for _, r := range out {
			counts[r.ID]++
		}
	}
	return changed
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
