package egress

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func matchSessionRuleID(matched *string, fullID, key string) bool {
	if !api.PolicyRuleIDMatches(fullID, key) {
		return false
	}
	if *matched == "" {
		*matched = fullID
		return false
	}
	return fullID != *matched
}

func ambiguousRuleListID(matched *string, list []rule, action, key string) bool {
	for _, r := range list {
		if matchSessionRuleID(matched, ruleFullID("session", action, r.Raw), key) {
			return true
		}
	}
	return false
}

// ambiguousSessionRuleID reports whether key matches more than one distinct
// removable session rule by ID across onceRules, grants, allows, denies,
// pushGrants and modelTools.
func ambiguousSessionRuleID(cur *policySnapshot, onceRules []onceRule, key string) bool {
	if len(key) < 7 {
		return false
	}
	var matched string
	for _, or := range onceRules {
		if matchSessionRuleID(&matched, ruleFullID("session", "allow", or.rule.Raw), key) {
			return true
		}
	}
	if ambiguousRuleListID(&matched, cur.grants, "allow", key) ||
		ambiguousRuleListID(&matched, cur.allows, "allow", key) ||
		ambiguousRuleListID(&matched, cur.denies, "deny", key) {
		return true
	}
	for _, pg := range cur.pushGrants {
		if matchSessionRuleID(&matched, api.PolicyRuleFullID("session", "", "allow", string(api.DoorPush), pg.canonical, ""), key) {
			return true
		}
	}
	for host, set := range cur.modelTools {
		tools := sortedToolGrants(set)
		if len(tools) == 0 {
			continue
		}
		if matchSessionRuleID(&matched, api.PolicyRuleFullID("session", "", "allow", api.DefaultPolicyDoor, host, "tools="+strings.Join(tools, ",")), key) {
			return true
		}
	}
	return false
}

func removeMatchingModelTools(cur map[string]map[string]bool, key string, allowIDMatch bool) (map[string]map[string]bool, bool) {
	if len(cur) == 0 || !allowIDMatch {
		return cur, false
	}
	for host, set := range cur {
		tools := sortedToolGrants(set)
		if len(tools) == 0 {
			continue
		}
		fullID := api.PolicyRuleFullID("session", "", "allow", api.DefaultPolicyDoor, host, "tools="+strings.Join(tools, ","))
		if api.PolicyRuleIDMatches(fullID, key) {
			next := cloneModelTools(cur)
			delete(next, host)
			return next, true
		}
	}
	return cur, false
}

func sortedToolGrants(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for name, ok := range set {
		if ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func removeMatchingPushGrant(list []pushGrant, key string, allowIDMatch bool) ([]pushGrant, bool) {
	_, _, normKey, normErr := api.NormalizePushRepo(key)
	for i, pg := range list {
		fullID := api.PolicyRuleFullID("session", "", "allow", string(api.DoorPush), pg.canonical, "")
		if (allowIDMatch && api.PolicyRuleIDMatches(fullID, key)) || strings.EqualFold(pg.canonical, key) || (normErr == nil && strings.EqualFold(pg.canonical, normKey)) {
			out := make([]pushGrant, 0, len(list)-1)
			out = append(out, list[:i]...)
			out = append(out, list[i+1:]...)
			return out, true
		}
	}
	return list, false
}

func removeMatchingRule(list []rule, layer, action, key, normKey string, allowIDMatch bool) ([]rule, bool) {
	for i, r := range list {
		if ruleMatchesKey(r, layer, action, key, normKey, allowIDMatch) {
			out := make([]rule, 0, len(list)-1)
			out = append(out, list[:i]...)
			out = append(out, list[i+1:]...)
			return out, true
		}
	}
	return list, false
}

func ruleMatchesKey(r rule, layer, action, key, normKey string, allowIDMatch bool) bool {
	if allowIDMatch && api.PolicyRuleIDMatches(ruleFullID(layer, action, r.Raw), key) {
		return true
	}
	if normalizeRuleTarget(r.Raw) == normKey {
		return true
	}
	return !r.IsHTTPScoped() && canonicalRuleTarget(r) == normKey
}

// normalizeRuleTarget returns one canonical target string that normalises the
// HTTP method to uppercase and host/IP to lowercase while preserving HTTP path
// case, matching grant.CheckHost and grant.RuleID.
func normalizeRuleTarget(target string) string {
	trimmed := strings.TrimSpace(target)
	if chk, err := grant.CheckHost(trimmed, true, false); err == nil {
		return chk.Canonical
	}
	return trimmed
}

// ruleFullID computes the full 53-character deterministic rule identifier of
// spec 8.2 via grant.FullRuleID.
func ruleFullID(layer, action, target string) string {
	kind, name, _ := strings.Cut(layer, ":")
	return grant.FullRuleID(api.Rule{
		Layer:     api.LayerKind(kind),
		LayerName: name,
		Action:    action,
		Door:      api.DefaultPolicyDoor,
		Target:    normalizeRuleTarget(target),
	})
}

// ruleID computes the deterministic rule identifier of spec 8.2 via grant.RuleID.
func ruleID(layer, action, target string) string {
	return ruleFullID(layer, action, target)[:7]
}

func canonicalRuleTarget(r rule) string {
	if r.Kind == ruleExactHost && r.Port == 443 {
		return r.Host
	}
	if r.Kind == ruleExactHost && r.Port > 0 {
		return net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	}
	return r.Raw
}
