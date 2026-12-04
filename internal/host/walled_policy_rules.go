package host

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
)

func appendModelToolPolicyRules(out []api.PolicyRule, pol *api.Policy) []api.PolicyRule {
	if pol == nil || len(pol.Network.ModelTools) == 0 {
		return out
	}
	hosts := make([]string, 0, len(pol.Network.ModelTools))
	for h := range pol.Network.ModelTools {
		if len(pol.Network.ModelTools[h]) > 0 {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tools := sortedUniqueStrings(pol.Network.ModelTools[h])
		if len(tools) == 0 {
			continue
		}
		layer, removable := modelToolOrigin(pol.Layers, h)
		out = append(out, api.PolicyRule{
			ID:        api.PolicyRuleID("session", "", "allow", api.DefaultPolicyDoor, h, "tools="+strings.Join(tools, ",")),
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    h,
			Layer:     layer,
			Tools:     tools,
			Removable: removable,
		})
	}
	return out
}

func modelToolOrigin(layers []api.Layer, host string) (layer string, removable bool) {
	layer = "session"
	for _, l := range layers {
		if l.Network == nil || len(l.Network.ModelTools[host]) == 0 {
			continue
		}
		if l.Kind == api.LayerSession {
			return "session", true
		}
		layer = grant.LayerLabel(l.Kind, l.Name)
	}
	return layer, layer == "session"
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func validateSessionModelToolGrant(target string, rawTools []string) (string, []string, error) {
	normHost, err := api.NormalizeModelToolHost(target)
	if err != nil {
		msg, hint := splitTryHint(err, "Use a model host such as api.anthropic.com.")
		return "", nil, UserError("model_tools_invalid", msg, hint)
	}
	tools := make([]string, 0, len(rawTools))
	for _, raw := range rawTools {
		name := strings.TrimSpace(raw)
		if !api.ValidModelToolGrant(name) {
			return "", nil, UserError(
				"model_tools_invalid",
				fmt.Sprintf("unknown model tool grant %q for %s", raw, normHost),
				"Use web_fetch, web_search, code_execution, mcp, url_content or files.",
			)
		}
		if !slices.Contains(tools, name) {
			tools = append(tools, name)
		}
	}
	slices.Sort(tools)
	return normHost, tools, nil
}

func findOrInsertSessionLayer(layers []api.Layer) ([]api.Layer, int) {
	for i := range layers {
		if layers[i].Kind == api.LayerSession {
			return layers, i
		}
	}
	for i := range layers {
		if layers[i].Kind == api.LayerLockdown {
			layers = slices.Insert(layers, i, api.Layer{Kind: api.LayerSession})
			return layers, i
		}
	}
	layers = append(layers, api.Layer{Kind: api.LayerSession})
	return layers, len(layers) - 1
}

// ApplySessionRuleToManifest validates a session-layer rule, checks locks,
// appends it to m.Layers' session layer, updates m.Policy and m.Wall.PolicyTOML,
// and returns the rule and new PolicyTOML.
func ApplySessionRuleToManifest(m *Manifest, a api.PolicyAddArgs) (api.PolicyRule, string, error) {
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "allow"
	}
	if action != "allow" && action != "deny" {
		return api.PolicyRule{}, "", UserError("bad_request", fmt.Sprintf("invalid rule action %q", a.Action), "Use allow or deny.")
	}
	door := strings.ToLower(strings.TrimSpace(a.Door))
	if door == "" {
		door = string(api.DoorNet)
	}
	if issue := api.ValidatePolicyRuleLifetime(action, door, len(a.Tools) > 0, a.Once, a.ExpiresAt != nil); issue != nil {
		return api.PolicyRule{}, "", UserError("bad_request", issue.Message, issue.Hint)
	}
	layers := cloneLayers(m.Layers)
	if len(layers) == 0 {
		var serr error
		layers, serr = seedLayersFromWall(m)
		if serr != nil {
			return api.PolicyRule{}, "", serr
		}
	}
	layers, sessIdx := findOrInsertSessionLayer(layers)

	if len(a.Tools) > 0 {
		if door != string(api.DoorNet) || action != "allow" {
			return api.PolicyRule{}, "", UserError("bad_request", "--tools applies only to net allow rules", "Pass a model host with `"+brand.Name+" policy allow <host> --tools <name> --in <session>`.")
		}
		return applySessionModelToolRule(m, layers, sessIdx, a.Target, a.Tools)
	}

	chk, err := grant.CheckDoorTarget(door, a.Target, action == "deny", a.AllowIDN)
	if err != nil {
		if te, ok := grant.IsTargetError(err); ok {
			return api.PolicyRule{}, "", UserError(te.Code, te.Message, te.Hint)
		}
		return api.PolicyRule{}, "", UserError("bad_rule", err.Error(), "Check the rule target and door.")
	}
	rule := grant.FillRuleID(api.Rule{
		Action:    action,
		Door:      door,
		Target:    chk.Canonical,
		Mode:      strings.TrimSpace(a.Mode),
		Layer:     api.LayerSession,
		Once:      a.Once,
		ExpiresAt: a.ExpiresAt,
		Source:    a.Source,
	})
	layers[sessIdx].Rules = append(layers[sessIdx].Rules, rule)

	_, tomlDoc, err := commitMergedManifestPolicy(m, layers)
	if err != nil {
		return api.PolicyRule{}, "", err
	}
	once := 0
	if rule.Once {
		once = 1
	}
	return api.PolicyRule{
		ID:        rule.ID,
		Action:    rule.Action,
		Door:      rule.Door,
		Target:    rule.Target,
		Layer:     "session",
		Once:      once,
		ExpiresAt: rule.ExpiresAt,
		Removable: true,
	}, tomlDoc, nil
}

func applySessionModelToolRule(m *Manifest, layers []api.Layer, sessIdx int, target string, rawTools []string) (api.PolicyRule, string, error) {
	normHost, tools, err := validateSessionModelToolGrant(target, rawTools)
	if err != nil {
		return api.PolicyRule{}, "", err
	}
	basePol, err := mergeManifestLayers(m, layers)
	if err != nil {
		return api.PolicyRule{}, "", mapMergePolicyError(err)
	}
	if dec := grant.Decide(basePol, string(api.DoorNet), normHost, "", time.Now()); dec.Locked && dec.Action == "deny" {
		return api.PolicyRule{}, "", UserError("policy_locked",
			fmt.Sprintf("%s is locked by %s and cannot be granted tools", normHost, dec.Layer),
			"Edit [lock] in config.toml or drop the conflicting tool grant.")
	}
	var nw api.LayerNetwork
	if layers[sessIdx].Network != nil {
		nw = *layers[sessIdx].Network
	}
	nw.ModelTools = cloneModelToolsMap(nw.ModelTools)
	if nw.ModelTools == nil {
		nw.ModelTools = map[string][]string{}
	}
	nw.ModelTools[normHost] = sortedUniqueStrings(append(nw.ModelTools[normHost], tools...))
	layers[sessIdx].Network = &nw

	pol, tomlDoc, err := commitMergedManifestPolicy(m, layers)
	if err != nil {
		return api.PolicyRule{}, "", err
	}
	resultTools := sortedUniqueStrings(pol.Network.ModelTools[normHost])
	if len(resultTools) == 0 {
		resultTools = nw.ModelTools[normHost]
	}
	id := api.PolicyRuleID("session", "", "allow", api.DefaultPolicyDoor, normHost, "tools="+strings.Join(resultTools, ","))
	return api.PolicyRule{
		ID:        id,
		Action:    "allow",
		Door:      api.DefaultPolicyDoor,
		Target:    normHost,
		Layer:     "session",
		Tools:     resultTools,
		Removable: true,
	}, tomlDoc, nil
}

func commitMergedManifestPolicy(m *Manifest, layers []api.Layer) (*api.Policy, string, error) {
	pol, err := mergeManifestLayers(m, layers)
	if err != nil {
		if ple, ok := grant.IsPolicyLocked(err); ok {
			return nil, "", UserError("policy_locked", ple.Message, ple.Hint)
		}
		return nil, "", UserError("bad_policy", err.Error(), "Check the rule.")
	}
	tomlDoc := ""
	if m.Wall != nil {
		tomlDoc = buildManifestPolicyTOML(m, pol)
		if _, perr := egress.ParsePolicy([]byte(tomlDoc)); perr != nil {
			return nil, "", UserError("bad_policy", perr.Error(), "Check the session policy rules.")
		}
	}
	m.Layers = pol.Layers
	m.Policy = pol
	if m.Wall != nil && tomlDoc != "" {
		wallCopy := *m.Wall
		wallCopy.PolicyTOML = tomlDoc
		wallCopy.Preset = pol.Sandbox.Preset
		m.Wall = &wallCopy
	}
	return pol, tomlDoc, nil
}

// RemoveSessionRuleFromManifest removes matching session-layer rule(s) by ID or
// target, re-merges m.Layers, and updates m.Policy and m.Wall.PolicyTOML.
func RemoveSessionRuleFromManifest(m *Manifest, idOrTarget string) (api.Rule, string, error) {
	key := strings.TrimSpace(idOrTarget)
	if key == "" {
		return api.Rule{}, "", UserError("bad_request", "rule ID or target is empty", "Pass a rule ID (such as g7k2m4q) or target.")
	}
	preModelTools, mergedSessionIDs := collectMergedSessionPolicyState(m)
	layers := cloneLayers(m.Layers)
	removed := 0
	var removedRule api.Rule
	for i := range layers {
		if layers[i].Kind != api.LayerSession {
			continue
		}
		kept, layerRemoved, first := filterSessionLayerRules(layers[i], mergedSessionIDs, key, removed == 0, removedRule)
		removed += layerRemoved
		removedRule = first
		layers[i].Rules = kept
		if layers[i].Network != nil {
			nw := *layers[i].Network
			nw.Allow = nil
			nw.Deny = nil
			nw.Push = nil
			if len(nw.ModelTools) > 0 {
				var mtRemoved int
				nw.ModelTools, mtRemoved, removedRule = removeSessionModelTools(nw.ModelTools, preModelTools, key, removed == 0, removedRule)
				removed += mtRemoved
			}
			layers[i].Network = &nw
		}
	}
	if removed == 0 {
		return api.Rule{}, "", sessionRuleNotFoundError(m, key)
	}
	_, tomlDoc, err := commitMergedManifestPolicy(m, layers)
	if err != nil {
		return api.Rule{}, "", err
	}
	return removedRule, tomlDoc, nil
}

func collectMergedSessionPolicyState(m *Manifest) (map[string][]string, map[string]string) {
	prePol, perr := mergedPolicyForManifest(m)
	if perr != nil || prePol == nil {
		return nil, nil
	}
	mergedSessionIDs := make(map[string]string, len(prePol.Rules))
	for _, r := range prePol.Rules {
		if r.Layer == api.LayerSession && r.ID != "" {
			mergedSessionIDs[grant.FullRuleID(r)] = r.ID
		}
	}
	return prePol.Network.ModelTools, mergedSessionIDs
}

func filterSessionLayerRules(layer api.Layer, mergedSessionIDs map[string]string, key string, captureFirst bool, prev api.Rule) ([]api.Rule, int, api.Rule) {
	rules := grant.NormalizeLayerRules(layer)
	kept := make([]api.Rule, 0, len(rules))
	removed := 0
	first := prev
	for _, r := range rules {
		if mid, ok := mergedSessionIDs[grant.FullRuleID(r)]; ok && len(mid) > len(r.ID) {
			r.ID = mid
		}
		if grant.RuleMatchesID(r, key) || strings.EqualFold(r.Target, key) {
			if captureFirst && removed == 0 {
				first = r
			}
			removed++
			continue
		}
		kept = append(kept, r)
	}
	return kept, removed, first
}

func sessionRuleNotFoundError(m *Manifest, key string) error {
	sel := m.ID
	if sel == "" {
		sel = m.Name
	}
	target := "<host>/<session>"
	if m.HostName != "" && sel != "" {
		target = api.ShellQuote(m.HostName + "/" + sel)
	} else if sel != "" {
		target = "<host>/" + api.ShellQuote(sel)
	}
	return UserError("not_found", fmt.Sprintf("no rule matching %q in session %s", key, m.ID), "List rules with `"+brand.Name+" policy ls --in "+target+"`.")
}

func removeSessionModelTools(raw, merged map[string][]string, key string, captureFirst bool, prev api.Rule) (map[string][]string, int, api.Rule) {
	mt := cloneModelToolsMap(raw)
	hosts := make([]string, 0, len(mt))
	for h := range mt {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	removed := 0
	first := prev
	for _, h := range hosts {
		tools := sortedUniqueStrings(mt[h])
		toolFullID := api.PolicyRuleFullID("session", "", "allow", api.DefaultPolicyDoor, h, "tools="+strings.Join(tools, ","))
		toolID := toolFullID[:7]
		mergedRaw := merged[h]
		if len(mergedRaw) == 0 {
			mergedRaw = merged[strings.ToLower(strings.TrimSpace(h))]
		}
		mergedTools := sortedUniqueStrings(mergedRaw)
		mergedFullID := ""
		if len(mergedTools) > 0 {
			mergedFullID = api.PolicyRuleFullID("session", "", "allow", api.DefaultPolicyDoor, h, "tools="+strings.Join(mergedTools, ","))
		}
		toolMatched := api.PolicyRuleIDMatches(toolFullID, key)
		mergedMatched := mergedFullID != "" && api.PolicyRuleIDMatches(mergedFullID, key)
		if toolMatched || mergedMatched || strings.EqualFold(h, key) {
			if captureFirst && removed == 0 {
				matchedID := toolID
				if mergedMatched || toolMatched {
					matchedID = key
				}
				first = api.Rule{
					ID:     matchedID,
					Action: "allow",
					Door:   api.DefaultPolicyDoor,
					Target: h,
					Mode:   "tools=" + strings.Join(tools, ","),
					Layer:  api.LayerSession,
					Tools:  tools,
				}
			}
			removed++
			delete(mt, h)
		}
	}
	if len(mt) == 0 {
		return nil, removed, first
	}
	return mt, removed, first
}
