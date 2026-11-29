package grant

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

// PresetHosts returns the built-in allowed hosts for preset ("locked",
// "balanced", "open"). Kept in sync with internal/egress/rules/presets.toml
// and verified by internal/egress tests.
func PresetHosts(preset string) []string {
	if strings.ToLower(strings.TrimSpace(preset)) != "balanced" {
		return nil
	}
	return []string{
		"registry.npmjs.org",
		"pypi.org",
		"files.pythonhosted.org",
		"proxy.golang.org",
		"sum.golang.org",
		"crates.io",
		"index.crates.io",
		"static.crates.io",
		"rubygems.org",
		"github.com",
		"api.github.com",
		"objects.githubusercontent.com",
		"raw.githubusercontent.com",
		"codeload.github.com",
		"gitlab.com",
	}
}

// Decision is the result of evaluating a target against a merged Policy
// (used by `policy check` and tests; mirrors egress flat deny-wins semantics).
type Decision struct {
	Action    string `json:"action"` // "allow", "deny", "ask", "classify"
	Door      string `json:"door"`
	Target    string `json:"target"`
	RuleID    string `json:"rule_id,omitempty"`
	Rule      string `json:"rule,omitempty"`
	Layer     string `json:"layer"`
	Reason    string `json:"reason"`
	Locked    bool   `json:"locked,omitempty"`
	IsUnknown bool   `json:"is_unknown,omitempty"`
}

// Decide evaluates target on door against policy, naming the deciding rule and
// its layer (isolation spec 8.2, 9.1).
func Decide(p *api.Policy, door, target, agentKind string, now time.Time) Decision {
	if door == "" {
		door = string(api.DoorNet)
	}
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
		return decideNet(p, target, agentKind, now)
	}
	return decideOtherDoor(p, door, target, now)
}

func decideNet(p *api.Policy, target, agentKind string, now time.Time) Decision {
	cand, err := CheckHost(target, false, true)
	if err != nil {
		return Decision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: target,
			Layer:  "built-in",
			Reason: err.Error(),
		}
	}

	// 1. Locks always win over every layer (spec 8.2 rule 4).
	if lr, ok := findMatchingNetRule(p.Locks, cand, true, now); ok {
		return Decision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: cand.Canonical,
			RuleID: lr.ID,
			Rule:   lr.Target,
			Layer:  "lock:" + LayerLabel(lr.Layer, lr.LayerName),
			Reason: "denied by lock",
			Locked: true,
		}
	}

	// 2. Any deny rule beats any allow rule across the merged policy (spec 8.2 rule 2, decision 0053).
	if dr, ok := findBestNetRule(p.Rules, "deny", cand, now); ok {
		return Decision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: cand.Canonical,
			RuleID: dr.ID,
			Rule:   dr.Target,
			Layer:  LayerLabel(dr.Layer, dr.LayerName),
			Reason: "denied by rule",
		}
	}

	// 3. Explicit allow rules (preferring narrowest layer if multiple match).
	if ar, ok := findBestNetRule(p.Rules, "allow", cand, now); ok {
		return Decision{
			Action: "allow",
			Door:   string(api.DoorNet),
			Target: cand.Canonical,
			RuleID: ar.ID,
			Rule:   ar.Target,
			Layer:  LayerLabel(ar.Layer, ar.LayerName),
			Reason: "allowed by rule",
		}
	}

	// 4. Built-in agent egress hosts.
	if agentKind != "" {
		if a, ok := agents.Find(agentKind); ok {
			for _, entry := range a.Egress {
				host := entry
				if i := strings.IndexByte(host, '/'); i >= 0 {
					host = host[:i]
				}
				if targetMatchesPattern(host, false, cand) {
					return Decision{
						Action: "allow",
						Door:   string(api.DoorNet),
						Target: cand.Canonical,
						Rule:   entry,
						Layer:  "built-in:agent:" + agentKind,
						Reason: "allowed by agent table",
					}
				}
			}
		}
	}

	// 5. Built-in preset (locked, balanced, open).
	preset := p.Sandbox.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	presetLayer := p.ValueSources["sandbox.preset"]
	if presetLayer == "" {
		presetLayer = "built-in"
	}
	if preset == "open" {
		if cand.Private && p.Network.LAN != nil && !*p.Network.LAN {
			return Decision{
				Action: "deny",
				Door:   string(api.DoorNet),
				Target: cand.Canonical,
				Rule:   "private-range",
				Layer:  "built-in",
				Reason: "private LAN addresses are refused because network.lan is false",
			}
		}
		return Decision{
			Action: "allow",
			Door:   string(api.DoorNet),
			Target: cand.Canonical,
			Rule:   "preset:open",
			Layer:  "built-in:preset:open (" + presetLayer + ")",
			Reason: "allowed by preset open",
		}
	}
	for _, ph := range PresetHosts(preset) {
		if targetMatchesPattern(ph, false, cand) {
			return Decision{
				Action: "allow",
				Door:   string(api.DoorNet),
				Target: cand.Canonical,
				Rule:   ph,
				Layer:  fmt.Sprintf("built-in:preset:%s (%s)", preset, presetLayer),
				Reason: "allowed by preset " + preset,
			}
		}
	}

	// 6. Unknown action when no rule matches.
	unk := p.Network.Unknown
	if unk == "" {
		unk = "deny"
	}
	unkLayer := p.ValueSources["network.unknown"]
	if unkLayer == "" {
		unkLayer = "built-in"
	}
	return Decision{
		Action:    unk,
		Door:      string(api.DoorNet),
		Target:    cand.Canonical,
		Rule:      "unknown:" + unk,
		Layer:     unkLayer,
		Reason:    "no rule matched; network.unknown is " + unk,
		IsUnknown: true,
	}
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

func findBlockingLock(locks []api.Rule, candidateTarget string) (api.Rule, bool) {
	cand, err := CheckHost(candidateTarget, false, true)
	if err != nil {
		return api.Rule{}, false
	}
	return findMatchingNetRule(locks, cand, true, time.Time{})
}

func findMatchingNetRule(rules []api.Rule, cand HostCheckResult, isDeny bool, now time.Time) (api.Rule, bool) {
	for _, r := range rules {
		if r.Door != string(api.DoorNet) {
			continue
		}
		if !now.IsZero() && r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			continue
		}
		if targetMatchesPattern(r.Target, isDeny, cand) {
			return r, true
		}
	}
	return api.Rule{}, false
}

func findBestNetRule(rules []api.Rule, action string, cand HostCheckResult, now time.Time) (api.Rule, bool) {
	isDeny := action == "deny"
	var best api.Rule
	found := false
	for _, r := range rules {
		if r.Door != string(api.DoorNet) || r.Action != action {
			continue
		}
		if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			continue
		}
		if !targetMatchesPattern(r.Target, isDeny, cand) {
			continue
		}
		if !found || LayerOrder(r.Layer) >= LayerOrder(best.Layer) {
			best = r
			found = true
		}
	}
	return best, found
}

// targetMatchesPattern reports whether cand (a host, host:port, wildcard, CIDR
// or HTTP-scoped target) is covered by rulePattern.
func targetMatchesPattern(rulePattern string, isDeny bool, cand HostCheckResult) bool {
	pat, err := CheckHost(rulePattern, isDeny, true)
	if err != nil {
		return false
	}
	if pat.Port != 0 && cand.Port != 0 && pat.Port != cand.Port {
		return false
	}
	if pat.Method != "" && cand.Method != "" && !strings.EqualFold(pat.Method, cand.Method) {
		return false
	}
	if pat.Method != "" && cand.Method == "" {
		return false
	}
	if pat.Path != "" && cand.Path == "" {
		return false
	}
	if pat.Path != "" && cand.Path != "" && pat.Path != cand.Path {
		if !strings.HasSuffix(pat.Path, "/") || !strings.HasPrefix(cand.Path, pat.Path) {
			return false
		}
	}
	return hostsMatch(pat, cand)
}

func hostsMatch(pat, cand HostCheckResult) bool {
	if pat.IsIP {
		if !cand.IsIP {
			return false
		}
		return pat.Prefix.Overlaps(cand.Prefix)
	}
	if cand.IsIP {
		return false
	}
	if !pat.Wildcard && !cand.Wildcard {
		return pat.Host == cand.Host
	}
	if pat.Wildcard {
		suffix := strings.TrimPrefix(pat.Host, "*.")
		if cand.Wildcard {
			candSuffix := strings.TrimPrefix(cand.Host, "*.")
			return candSuffix == suffix || strings.HasSuffix(candSuffix, "."+suffix)
		}
		return len(cand.Host) > len(suffix)+1 &&
			strings.HasSuffix(cand.Host, suffix) &&
			cand.Host[len(cand.Host)-len(suffix)-1] == '.'
	}
	return false
}

// IsPrivateAddr reports whether raw IP string is inside an RFC 1918 / private range.
func IsPrivateAddr(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return isPrivatePrefix(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
}
