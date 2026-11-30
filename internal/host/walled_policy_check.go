package host

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// CheckPolicyManifest evaluates a policy check request against a walled
// session's trusted manifest using the host's live network interface addresses.
// Used for non-net doors and stopped sessions without a running egress process.
func CheckPolicyManifest(m *Manifest, a api.PolicyCheckArgs) api.PolicyDecision {
	door := strings.ToLower(strings.TrimSpace(a.Door))
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	agent := strings.TrimSpace(a.Agent)
	if agent == "" && m != nil {
		agent = m.Agent.Kind
	}
	pol := mergedPolicyForManifest(m)
	if pol == nil && m != nil && m.Wall != nil {
		pol = &api.Policy{
			Sandbox: api.LayerSandbox{Wall: m.Wall.Level, Preset: m.Wall.Preset, Profile: m.Wall.Profile},
			Network: api.LayerNetwork{Unknown: m.Wall.Unknown, LAN: m.Wall.NetworkLAN, Hold: m.Wall.Hold, AskOpen: m.Wall.AskOpen},
		}
	}
	addrs, _ := grant.NewAddressPolicy()
	return grant.DecideWithOptions(pol, door, a.Target, agent, grant.DecideOptions{
		Now:   time.Now(),
		Addrs: addrs,
	})
}

// EnrichPolicyDecision overlays originating manifest layer labels and
// deterministic rule IDs onto a PolicyDecision returned by the running egress
// process, without changing its decision, rule, reason or refused-range result.
func EnrichPolicyDecision(dec api.PolicyDecision, m *Manifest) api.PolicyDecision {
	if m == nil {
		return dec
	}
	pol := mergedPolicyForManifest(m)
	if pol == nil {
		return dec
	}
	if dec.Door != string(api.DoorNet) && dec.Door != string(api.DoorPush) {
		return dec
	}
	if dec.Rule == "range" || strings.HasPrefix(dec.Rule, "gateway:") || dec.Rule == "invalid" {
		return dec
	}
	if dec.IsUnknown {
		if src := pol.ValueSources["network.unknown"]; src != "" {
			dec.Layer = src
		}
		return dec
	}
	if strings.HasPrefix(dec.Layer, "built-in:preset:") {
		if src := pol.ValueSources["sandbox.preset"]; src != "" {
			if prefix, _, ok := strings.Cut(dec.Layer, " ("); ok {
				dec.Layer = prefix + " (" + src + ")"
			}
		}
		return dec
	}
	return enrichRuleLayerFromMerged(dec, pol)
}

func enrichRuleLayerFromMerged(dec api.PolicyDecision, pol *api.Policy) api.PolicyDecision {
	targetLower := strings.ToLower(strings.TrimSpace(dec.Rule))
	if dec.Locked {
		for _, lr := range pol.Locks {
			if lr.Door == dec.Door && strings.EqualFold(lr.Target, targetLower) {
				dec.RuleID = lr.ID
				dec.Layer = "lock:" + grant.LayerLabel(lr.Layer, lr.LayerName)
				return dec
			}
		}
		return dec
	}
	if dec.Layer != "session" {
		return dec
	}
	var best *api.Rule
	for i := range pol.Rules {
		r := pol.Rules[i]
		if r.Door != dec.Door || r.Action != dec.Action || !strings.EqualFold(r.Target, targetLower) {
			continue
		}
		if best == nil || grant.LayerOrder(r.Layer) >= grant.LayerOrder(best.Layer) {
			cp := r
			best = &cp
		}
	}
	if best != nil {
		dec.RuleID = best.ID
		dec.Layer = grant.LayerLabel(best.Layer, best.LayerName)
		return dec
	}
	if dec.Door == string(api.DoorPush) && slices.Contains(pol.Network.Push, dec.Rule) {
		dec.RuleID = api.PolicyRuleID("session", "", "allow", string(api.DoorPush), dec.Rule, "")
	}
	return dec
}

// PolicyAllowedPorts evaluates every port-door rule in m's merged policy and
// returns the sorted TCP ports currently allowed, respecting denies, locks,
// expiry and lockdown.
func PolicyAllowedPorts(m *Manifest) []int {
	if m == nil {
		return nil
	}
	pol := mergedPolicyForManifest(m)
	if pol == nil {
		return nil
	}
	now := time.Now()
	seen := map[int]struct{}{}
	for _, r := range pol.Rules {
		if r.Door != string(api.DoorPort) || r.Action != "allow" {
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(r.Target))
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		seen[p] = struct{}{}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		dec := grant.Decide(pol, string(api.DoorPort), strconv.Itoa(p), "", now)
		if dec.Action == "allow" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func appendNonEgressRules(out []api.PolicyRule, pol *api.Policy) []api.PolicyRule {
	if pol == nil {
		return out
	}
	now := time.Now()
	for _, lr := range pol.Locks {
		if lr.Door == "" || lr.Door == string(api.DoorNet) || lr.Door == string(api.DoorPush) {
			continue
		}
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
		if r.Door == "" || r.Door == string(api.DoorNet) || r.Door == string(api.DoorPush) {
			continue
		}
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

func seedLayersFromWall(m *Manifest) []api.Layer {
	if m == nil || m.Wall == nil {
		return nil
	}
	preset := m.Wall.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	nw := &api.LayerNetwork{
		Unknown:       m.Wall.Unknown,
		LAN:           m.Wall.NetworkLAN,
		Hold:          m.Wall.Hold,
		AskOpen:       m.Wall.AskOpen,
		UploadBudget:  m.Wall.UploadBudget,
		MinReleaseAge: m.Wall.MinReleaseAge,
	}
	if m.Wall.ModelBudget > 0 {
		b := m.Wall.ModelBudget
		nw.ModelBudget = &b
	}
	return []api.Layer{{
		Kind: api.LayerAll,
		Sandbox: &api.LayerSandbox{
			Preset:          preset,
			PackageManagers: m.Wall.PackageManagers,
		},
		Network: nw,
	}}
}

func fallbackString(val, fallback string) string {
	if val != "" {
		return val
	}
	return fallback
}

func syncWalledString(dst *string, explicit, val string) {
	if val != "" && (strings.TrimSpace(explicit) != "" || *dst == "") {
		*dst = val
	}
}
