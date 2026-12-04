package grant

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// OfflineHostInterfaceNote explains that host interface addresses can only be
// checked by asking a session's egress process on the host.
const OfflineHostInterfaceNote = "host interface addresses are checked on the host; pass --in <host>/<session> to ask the session's egress process"

// NetPolicy holds the compiled network rules and settings evaluated by
// EvaluateNet. Both internal/egress.Engine and policy check populate a
// NetPolicy and call EvaluateNet (decision 0064: one source of truth).
type NetPolicy struct {
	Agent         string
	Preset        string // "locked", "balanced", "open"
	PresetSource  string // layer label for sandbox.preset (default "built-in")
	LAN           bool
	Unknown       string // "deny", "ask", "allow", "classify"
	UnknownSource string // layer label for network.unknown (default "built-in")
	AskPaused     bool   // true when live hold manager paused ask after refusals
	Locks         []NetRule
	Denies        []NetRule
	Allows        []NetRule
	Grants        []NetRule
	Once          []NetRule
	AgentRules    []NetRule
	PresetRules   []NetRule
	PushHosts     map[string]string   // normalized host -> canonical repo
	GatewayHosts  map[string]struct{} // normalized model gateway-only hosts
}

// NetEvalOptions supplies the destination, clock and address policy to EvaluateNet.
type NetEvalOptions struct {
	Host     string
	Port     int
	Prefix   netip.Prefix // optional CIDR prefix (when evaluating a CIDR target)
	Target   string       // optional display target string (defaults to normalized host/prefix)
	Method   string       // optional HTTP method (empty for host/port CONNECT checks)
	Path     string       // optional canonical HTTP path
	Now      time.Time
	Addrs    *AddressPolicy // when nil, uses BuiltinAddressPolicy() (built-in ranges without host interfaces)
	PeekOnce bool           // when true, checks NetPolicy.Once without consuming
}

// NetEvalResult is the shared outcome of EvaluateNet, carrying both the
// PolicyDecision for policy check and the exact EgressRule for egress auditing.
type NetEvalResult struct {
	Decision   api.PolicyDecision
	EgressRule string
	ExplicitIP bool
}

// EvaluateNet is the single source of truth for deciding a network destination
// against a merged network policy, including locks, denies, gateway-only model
// hosts, refused address ranges, host interface addresses, allows, grants,
// agent hosts, built-in presets, push hosts and unknown actions.
func EvaluateNet(p NetPolicy, opts NetEvalOptions) NetEvalResult {
	target, host, pfx, isIP, err := normalizeEvalTarget(opts)
	if err != nil {
		return invalidNetResult(opts.Target, opts.Host, err.Error())
	}
	port := opts.Port
	if port < 1 || port > 65535 {
		return invalidNetResult(target, host, fmt.Sprintf("invalid port %d", port))
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	addrs := opts.Addrs
	if addrs == nil {
		var aerr error
		addrs, aerr = loadBuiltinAddrs()
		if aerr != nil || addrs == nil {
			reason := "built-in address policy unavailable"
			if aerr != nil {
				reason = aerr.Error()
			}
			return invalidNetResult(target, host, reason)
		}
	}

	if res, ok := evalNetHardDenies(p, target, host, pfx, isIP, port, opts.Method, opts.Path, addrs); ok {
		return res
	}
	res := evalNetAllowsOrUnknown(p, target, host, pfx, isIP, port, opts.Method, opts.Path, now, opts.PeekOnce)
	res = applyLANRangeCheck(p, res, target, pfx, isIP, addrs)
	if res.EgressRule == "range" && opts.PeekOnce {
		if r, ok := matchExplicitIPNetAllow(p.Once, host, pfx, isIP, port, opts.Method, opts.Path, now); ok {
			res = applyLANRangeCheck(p, allowRuleResult(target, r, "once:"+r.Raw, "allowed once"), target, pfx, isIP, addrs)
		}
	}
	if isIP && !addrs.HasHostAddrs() && (res.Decision.Action != "deny" || res.Decision.IsUnknown) {
		res.Decision.Note = OfflineHostInterfaceNote
	}
	return res
}

func normalizeEvalTarget(opts NetEvalOptions) (display, host string, pfx netip.Prefix, isIP bool, err error) {
	if opts.Prefix.IsValid() {
		norm := normalizePrefix(opts.Prefix)
		h := norm.Addr().String()
		disp := opts.Target
		if disp == "" {
			if norm.IsSingleIP() {
				disp = h
			} else {
				disp = norm.String()
			}
		}
		return disp, h, norm, true, nil
	}
	h, err := NormalizeNetHost(opts.Host)
	if err != nil {
		return "", "", netip.Prefix{}, false, err
	}
	disp := opts.Target
	if disp == "" {
		disp = h
	}
	if addr, perr := netip.ParseAddr(h); perr == nil {
		clean := addr.WithZone("").Unmap()
		return disp, clean.String(), netip.PrefixFrom(clean, clean.BitLen()), true, nil
	}
	return disp, h, netip.Prefix{}, false, nil
}

func invalidNetResult(target, host, reason string) NetEvalResult {
	if target == "" {
		target = host
	}
	return NetEvalResult{
		Decision: api.PolicyDecision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: target,
			Rule:   "invalid",
			Layer:  "built-in",
			Reason: reason,
		},
		EgressRule: "invalid",
	}
}

func evalNetHardDenies(p NetPolicy, target, host string, pfx netip.Prefix, isIP bool, port int, method, path string, addrs *AddressPolicy) (NetEvalResult, bool) {
	if r, ok := matchNetDeny(p.Locks, host, pfx, isIP, port, method, path); ok {
		layer := r.Layer
		if layer == "" {
			layer = "lock"
		}
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "deny",
				Door:   string(api.DoorNet),
				Target: target,
				RuleID: r.ID,
				Rule:   r.Raw,
				Layer:  layer,
				Reason: "denied by lock",
				Locked: true,
			},
			EgressRule: "lock:" + r.Raw,
		}, true
	}
	if r, ok := matchNetDeny(p.Denies, host, pfx, isIP, port, method, path); ok {
		layer := r.Layer
		if layer == "" {
			layer = "session"
		}
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "deny",
				Door:   string(api.DoorNet),
				Target: target,
				RuleID: r.ID,
				Rule:   r.Raw,
				Layer:  layer,
				Reason: "denied by policy",
			},
			EgressRule: "deny:" + r.Raw,
		}, true
	}
	if _, ok := p.GatewayHosts[host]; ok {
		ruleName := "gateway:" + host
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "deny",
				Door:   string(api.DoorNet),
				Target: target,
				Rule:   ruleName,
				Layer:  "built-in",
				Reason: GatewayDirectDenyHint(host),
			},
			EgressRule: ruleName,
		}, true
	}
	if isIP && addrs != nil {
		if err := addrs.CheckPrefixPolicy(pfx, true, nil); err != nil {
			return rangeDenyResult(target, err), true
		}
	}
	return NetEvalResult{}, false
}

func evalNetAllowsOrUnknown(p NetPolicy, target, host string, pfx netip.Prefix, isIP bool, port int, method, path string, now time.Time, peekOnce bool) NetEvalResult {
	if r, ok := matchNetAllow(p.Allows, host, pfx, isIP, port, method, path, now); ok {
		return allowRuleResult(target, r, "allow:"+r.Raw, "allowed by rule")
	}
	if r, ok := matchNetAllow(p.Grants, host, pfx, isIP, port, method, path, now); ok {
		return allowRuleResult(target, r, "grant:"+r.Raw, "allowed by rule")
	}
	if r, ok := matchNetAllow(p.AgentRules, host, pfx, isIP, port, method, path, now); ok {
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "allow",
				Door:   string(api.DoorNet),
				Target: target,
				Rule:   r.Raw,
				Layer:  "built-in:agent:" + p.Agent,
				Reason: "allowed by agent table",
			},
			EgressRule: "agent:" + p.Agent,
		}
	}
	if res, ok := evalNetPresetAndPush(p, target, host, pfx, isIP, port, method, path, now); ok {
		return res
	}
	if peekOnce {
		if r, ok := matchNetAllow(p.Once, host, pfx, isIP, port, method, path, now); ok {
			return allowRuleResult(target, r, "once:"+r.Raw, "allowed once")
		}
	}
	return evalNetUnknown(p, target)
}

func evalNetPresetAndPush(p NetPolicy, target, host string, pfx netip.Prefix, isIP bool, port int, method, path string, now time.Time) (NetEvalResult, bool) {
	preset := p.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	presetSrc := p.PresetSource
	if presetSrc == "" {
		presetSrc = "built-in"
	}
	if preset == "open" {
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "allow",
				Door:   string(api.DoorNet),
				Target: target,
				Rule:   "preset:open",
				Layer:  "built-in:preset:open (" + presetSrc + ")",
				Reason: "allowed by preset open",
			},
			EgressRule: "preset:open",
		}, true
	}
	if r, ok := matchNetAllow(p.PresetRules, host, pfx, isIP, port, method, path, now); ok {
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action: "allow",
				Door:   string(api.DoorNet),
				Target: target,
				Rule:   r.Raw,
				Layer:  fmt.Sprintf("built-in:preset:%s (%s)", preset, presetSrc),
				Reason: "allowed by preset " + preset,
			},
			EgressRule: "preset:" + preset,
		}, true
	}
	if port == 443 && len(p.PushHosts) > 0 {
		if canon, ok := p.PushHosts[host]; ok {
			return NetEvalResult{
				Decision: api.PolicyDecision{
					Action: "allow",
					Door:   string(api.DoorNet),
					Target: target,
					Rule:   "push:" + canon,
					Layer:  "session",
					Reason: "allowed by push grant",
				},
				EgressRule: "push:" + canon,
			}, true
		}
	}
	return NetEvalResult{}, false
}

func evalNetUnknown(p NetPolicy, target string) NetEvalResult {
	unk := p.Unknown
	if unk == "" {
		unk = api.DefaultNetworkUnknown
	}
	unkSrc := p.UnknownSource
	if unkSrc == "" {
		unkSrc = "built-in"
	}
	if unk == "ask" && p.AskPaused {
		return NetEvalResult{
			Decision: api.PolicyDecision{
				Action:    "deny",
				Door:      string(api.DoorNet),
				Target:    target,
				Rule:      "unknown:deny",
				Layer:     unkSrc,
				Reason:    "asking is paused after refusals; new unknown hosts are refused",
				IsUnknown: true,
			},
			EgressRule: "unknown:deny",
		}
	}
	reason := "no rule matched; network.unknown is " + unk
	if unk == "allow" {
		reason = "allowed by unknown=allow"
	}
	return NetEvalResult{
		Decision: api.PolicyDecision{
			Action:    unk,
			Door:      string(api.DoorNet),
			Target:    target,
			Rule:      "unknown:" + unk,
			Layer:     unkSrc,
			Reason:    reason,
			IsUnknown: true,
		},
		EgressRule: "unknown:" + unk,
	}
}

func applyLANRangeCheck(p NetPolicy, res NetEvalResult, target string, pfx netip.Prefix, isIP bool, addrs *AddressPolicy) NetEvalResult {
	if !isIP || addrs == nil || res.Decision.Action != "allow" {
		return res
	}
	preset := p.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	allowLAN := preset == "open" && p.LAN
	var allowExplicit func(netip.Addr) bool
	if res.ExplicitIP {
		allowExplicit = func(netip.Addr) bool { return true }
	}
	if err := addrs.CheckPrefixPolicy(pfx, allowLAN, allowExplicit); err != nil {
		return rangeDenyResult(target, err)
	}
	return res
}

func allowRuleResult(target string, r NetRule, egressRule, reason string) NetEvalResult {
	layer := r.Layer
	if layer == "" {
		layer = "session"
	}
	return NetEvalResult{
		Decision: api.PolicyDecision{
			Action: "allow",
			Door:   string(api.DoorNet),
			Target: target,
			RuleID: r.ID,
			Rule:   r.Raw,
			Layer:  layer,
			Reason: reason,
		},
		EgressRule: egressRule,
		ExplicitIP: r.ExplicitIP,
	}
}

func rangeDenyResult(target string, err error) NetEvalResult {
	reason := err.Error()
	var refused *RefusedAddrError
	if errors.As(err, &refused) && refused.Reason != "" {
		reason = refused.Reason
	}
	return NetEvalResult{
		Decision: api.PolicyDecision{
			Action: "deny",
			Door:   string(api.DoorNet),
			Target: target,
			Rule:   "range",
			Layer:  "built-in",
			Reason: reason,
		},
		EgressRule: "range",
	}
}

func matchNetDeny(rules []NetRule, host string, pfx netip.Prefix, isIP bool, port int, method, path string) (NetRule, bool) {
	httpScoped := method != "" || path != ""
	for _, r := range rules {
		if !httpScoped && r.IsHTTPScoped() {
			continue
		}
		if matchOneNetRule(r, host, pfx, isIP, port, method, path, true) {
			return r, true
		}
	}
	return NetRule{}, false
}

func matchNetAllow(rules []NetRule, host string, pfx netip.Prefix, isIP bool, port int, method, path string, now time.Time) (NetRule, bool) {
	for _, r := range rules {
		if !r.IsActive(now) {
			continue
		}
		if matchOneNetRule(r, host, pfx, isIP, port, method, path, false) {
			return r, true
		}
	}
	return NetRule{}, false
}

func matchExplicitIPNetAllow(rules []NetRule, host string, pfx netip.Prefix, isIP bool, port int, method, path string, now time.Time) (NetRule, bool) {
	for _, r := range rules {
		if !r.ExplicitIP || !r.IsActive(now) {
			continue
		}
		if matchOneNetRule(r, host, pfx, isIP, port, method, path, false) {
			return r, true
		}
	}
	return NetRule{}, false
}

func matchOneNetRule(r NetRule, host string, pfx netip.Prefix, isIP bool, port int, method, path string, isDeny bool) bool {
	if method != "" || path != "" {
		if r.Method != "" && !strings.EqualFold(r.Method, method) {
			return false
		}
		if r.Path != "" {
			if path == "" || !MatchPathPattern(r.Path, path) {
				return false
			}
		}
	}
	if isIP && r.Kind == NetRulePrefix {
		return r.MatchesPrefix(pfx, port, isDeny)
	}
	return r.Matches(host, port)
}
