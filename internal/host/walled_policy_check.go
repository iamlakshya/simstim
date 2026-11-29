package host

import (
	"slices"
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
