package grant

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

// Decision is the result of evaluating a target against a merged Policy
// (shared by `policy check`, the egress process and tests).
type Decision = api.PolicyDecision

// DecideOptions customizes Decide (for example supplying a live AddressPolicy
// with the host's own interface addresses on the host side).
type DecideOptions struct {
	Now   time.Time
	Addrs *AddressPolicy
}

// Decide evaluates target on door against policy, naming the deciding rule and
// its layer (isolation spec 8.2, 9.1). For the net door it runs the exact same
// EvaluateNet decision code used by the egress process.
func Decide(p *api.Policy, door, target, agentKind string, now time.Time) Decision {
	return DecideWithOptions(p, door, target, agentKind, DecideOptions{Now: now})
}

// DecideWithOptions evaluates target on door against policy using opts.
func DecideWithOptions(p *api.Policy, door, target, agentKind string, opts DecideOptions) Decision {
	if door == "" {
		door = string(api.DoorNet)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if p == nil {
		return Decision{
			Action:    "deny",
			Door:      door,
			Target:    target,
			Layer:     "built-in",
			Reason:    "no policy",
			IsUnknown: true,
		}
	}
	if door == string(api.DoorNet) {
		return decideNet(p, target, agentKind, now, opts.Addrs)
	}
	return decideOtherDoor(p, door, target, now)
}

func decideNet(p *api.Policy, target, agentKind string, now time.Time, addrs *AddressPolicy) Decision {
	cand, err := CheckHost(target, false, true)
	if err != nil {
		return Decision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: target,
			Rule:   "invalid",
			Layer:  "built-in",
			Reason: err.Error(),
		}
	}
	netPol, err := buildNetPolicyFromMerged(p, agentKind, now)
	if err != nil {
		return Decision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: cand.Canonical,
			Rule:   "invalid",
			Layer:  "built-in",
			Reason: err.Error(),
		}
	}
	opts := NetEvalOptions{
		Host:     cand.Host,
		Port:     cand.Port,
		Target:   cand.Canonical,
		Method:   cand.Method,
		Path:     cand.Path,
		Now:      now,
		Addrs:    addrs,
		PeekOnce: true,
	}
	if cand.IsIP {
		opts.Prefix = cand.Prefix
	}
	return EvaluateNet(netPol, opts).Decision
}

func buildNetPolicyFromMerged(p *api.Policy, agentKind string, now time.Time) (NetPolicy, error) {
	preset := p.Sandbox.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	lan := api.DefaultNetworkLAN
	if p.Network.LAN != nil {
		lan = *p.Network.LAN
	}
	gwHosts, err := DefaultGatewayHosts()
	if err != nil {
		return NetPolicy{}, err
	}
	presetMap, err := PresetNetRules()
	if err != nil {
		return NetPolicy{}, err
	}

	locks, err := compilePolicyNetRules(p.Locks, "", true, now)
	if err != nil {
		return NetPolicy{}, err
	}
	denies, err := compilePolicyNetRules(p.Rules, "deny", true, now)
	if err != nil {
		return NetPolicy{}, err
	}
	allows, once, err := compilePolicyAllowRules(p.Rules, now)
	if err != nil {
		return NetPolicy{}, err
	}
	pushHosts := compilePolicyPushHosts(p)

	return NetPolicy{
		Agent:         agentKind,
		Preset:        preset,
		PresetSource:  p.ValueSources["sandbox.preset"],
		LAN:           lan,
		Unknown:       p.Network.Unknown,
		UnknownSource: p.ValueSources["network.unknown"],
		Locks:         locks,
		Denies:        denies,
		Allows:        allows,
		Once:          once,
		AgentRules:    compileAgentNetRules(agentKind),
		PresetRules:   presetMap[preset],
		PushHosts:     pushHosts,
		GatewayHosts:  gwHosts,
	}, nil
}

func compilePolicyNetRules(rules []api.Rule, wantAction string, isDeny bool, now time.Time) ([]NetRule, error) {
	out := make([]NetRule, 0, len(rules))
	for _, r := range rules {
		nr, ok, err := compileSinglePolicyNetRule(r, wantAction, isDeny, now)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, nr)
		}
	}
	sortNetRulesNarrowestFirst(out)
	return out, nil
}

func compilePolicyAllowRules(rules []api.Rule, now time.Time) (allows, once []NetRule, err error) {
	for _, r := range rules {
		nr, ok, cerr := compileSinglePolicyNetRule(r, "allow", false, now)
		if cerr != nil {
			return nil, nil, cerr
		}
		if !ok {
			continue
		}
		if r.Once {
			once = append(once, nr)
		} else {
			allows = append(allows, nr)
		}
	}
	sortNetRulesNarrowestFirst(allows)
	sortNetRulesNarrowestFirst(once)
	return allows, once, nil
}

func compileSinglePolicyNetRule(r api.Rule, wantAction string, isDeny bool, now time.Time) (NetRule, bool, error) {
	if r.Door != string(api.DoorNet) {
		return NetRule{}, false, nil
	}
	if wantAction != "" && r.Action != wantAction {
		return NetRule{}, false, nil
	}
	if !now.IsZero() && r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
		return NetRule{}, false, nil
	}
	nr, err := ParseNetRule(r.Target, isDeny)
	if err != nil {
		if isDeny {
			return NetRule{}, false, fmt.Errorf("invalid deny/lock rule %q: %w", r.Target, err)
		}
		return NetRule{}, false, nil
	}
	nr.ID = r.ID
	nr.LayerRank = LayerOrder(r.Layer)
	if wantAction == "" {
		nr.Layer = "lock:" + LayerLabel(r.Layer, r.LayerName)
	} else {
		nr.Layer = LayerLabel(r.Layer, r.LayerName)
	}
	if r.ExpiresAt != nil {
		nr.ExpiresAt = *r.ExpiresAt
	}
	return nr, true, nil
}

func sortNetRulesNarrowestFirst(rules []NetRule) {
	// Prefer narrowest layer first when multiple rules match (spec 8.2).
	slices.SortStableFunc(rules, func(a, b NetRule) int {
		return b.LayerRank - a.LayerRank
	})
}

func compileAgentNetRules(agentKind string) []NetRule {
	if agentKind == "" {
		return nil
	}
	a, ok := agents.Find(agentKind)
	if !ok {
		return nil
	}
	out := make([]NetRule, 0, len(a.Egress))
	for _, entry := range a.Egress {
		nr, err := ParseNetRule(entry, false)
		if err != nil {
			continue
		}
		out = append(out, nr)
	}
	return out
}

func compilePolicyPushHosts(p *api.Policy) map[string]string {
	if len(p.Network.Push) == 0 {
		return nil
	}
	out := make(map[string]string, len(p.Network.Push))
	for _, item := range p.Network.Push {
		host, _, canon, err := api.NormalizePushRepo(item)
		if err == nil && host != "" {
			out[host] = canon
		}
	}
	return out
}

func decideOtherDoor(p *api.Policy, door, target string, now time.Time) Decision {
	t := strings.TrimSpace(target)
	for _, lr := range p.Locks {
		if lr.Door == door && strings.EqualFold(lr.Target, t) {
			return Decision{
				Action: "deny",
				Door:   door,
				Target: t,
				RuleID: lr.ID,
				Rule:   lr.Target,
				Layer:  "lock:" + LayerLabel(lr.Layer, lr.LayerName),
				Reason: "denied by lock",
				Locked: true,
			}
		}
	}
	if dec, ok := matchOtherDoorRules(p.Rules, door, t, now); ok {
		return dec
	}
	if dec, ok := decideOtherDoorMergedList(p, door, t); ok {
		return dec
	}
	return Decision{
		Action:    "deny",
		Door:      door,
		Target:    t,
		Layer:     "built-in",
		Reason:    "no rule matched",
		IsUnknown: true,
	}
}

func matchOtherDoorRules(rules []api.Rule, door, target string, now time.Time) (Decision, bool) {
	var bestDeny, bestAllow *api.Rule
	for i := range rules {
		r := rules[i]
		if r.Door != door || (r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)) || !strings.EqualFold(r.Target, target) {
			continue
		}
		switch r.Action {
		case "deny":
			if bestDeny == nil || LayerOrder(r.Layer) >= LayerOrder(bestDeny.Layer) {
				cp := r
				bestDeny = &cp
			}
		case "allow":
			if bestAllow == nil || LayerOrder(r.Layer) >= LayerOrder(bestAllow.Layer) {
				cp := r
				bestAllow = &cp
			}
		}
	}
	if bestDeny != nil {
		return Decision{
			Action: "deny", Door: door, Target: target,
			RuleID: bestDeny.ID, Rule: bestDeny.Target,
			Layer:  LayerLabel(bestDeny.Layer, bestDeny.LayerName),
			Reason: "denied by rule",
		}, true
	}
	if bestAllow != nil {
		return Decision{
			Action: "allow", Door: door, Target: target,
			RuleID: bestAllow.ID, Rule: bestAllow.Target,
			Layer:  LayerLabel(bestAllow.Layer, bestAllow.LayerName),
			Reason: "allowed by rule",
		}, true
	}
	return Decision{}, false
}

func decideOtherDoorMergedList(p *api.Policy, door, target string) (Decision, bool) {
	switch door {
	case string(api.DoorSecret):
		if slices.Contains(p.Sandbox.Secrets, target) {
			return Decision{Action: "allow", Door: door, Target: target, Rule: target, Layer: "merged:sandbox.secrets", Reason: "listed in sandbox.secrets"}, true
		}
	case string(api.DoorSSHKey):
		if slices.Contains(p.Sandbox.SSHKeys, target) {
			return Decision{Action: "allow", Door: door, Target: target, Rule: target, Layer: "merged:sandbox.ssh_keys", Reason: "listed in sandbox.ssh_keys"}, true
		}
	case string(api.DoorMount):
		if slices.Contains(p.Sandbox.Mounts, target) {
			return Decision{Action: "allow", Door: door, Target: target, Rule: target, Layer: "merged:sandbox.mounts", Reason: "listed in sandbox.mounts"}, true
		}
	case string(api.DoorPush):
		if _, _, canon, err := api.NormalizePushRepo(target); err == nil {
			for _, item := range p.Network.Push {
				if _, _, itemCanon, ierr := api.NormalizePushRepo(item); ierr == nil && strings.EqualFold(itemCanon, canon) {
					return Decision{Action: "allow", Door: door, Target: canon, Rule: itemCanon, Layer: "merged:network.push", Reason: "listed in network.push"}, true
				}
			}
		}
		if p.Sandbox.Push != nil && *p.Sandbox.Push {
			return Decision{Action: "allow", Door: door, Target: target, Rule: "sandbox.push=true", Layer: p.ValueSources["sandbox.push"], Reason: "sandbox.push is enabled"}, true
		}
	case string(api.DoorPaste):
		if p.Sandbox.Paste == target || p.Sandbox.Paste == "any" {
			return Decision{Action: "allow", Door: door, Target: target, Rule: "sandbox.paste=" + p.Sandbox.Paste, Layer: p.ValueSources["sandbox.paste"], Reason: "allowed by sandbox.paste"}, true
		}
	}
	return Decision{}, false
}
