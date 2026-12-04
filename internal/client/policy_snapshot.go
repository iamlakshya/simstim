package client

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// GrantErrToUser translates grant lock and target errors into a UserError with
// the appropriate exit kind. Unrecognised errors are returned unchanged.
func GrantErrToUser(err error) error {
	if ple, ok := grant.IsPolicyLocked(err); ok {
		return &UserError{
			Msg:  ple.Message,
			Hint: ple.Hint,
			Code: "policy_locked",
			Kind: KindRefused,
		}
	}
	if te, ok := grant.IsTargetError(err); ok {
		kind := KindUsage
		switch te.Code {
		case "grant_refused", "grant_wildcard", "grant_idn", "grant_public":
			kind = KindRefused
		}
		return &UserError{
			Msg:  te.Message,
			Hint: te.Hint,
			Code: te.Code,
			Kind: kind,
		}
	}
	return err
}

// AppendModelToolRuleList appends sorted synthetic allow rules representing
// model_tools grants declared on a single policy layer.
func AppendModelToolRuleList(rules []api.PolicyRule, layerKind, layerName string, m map[string][]string) []api.PolicyRule {
	if len(m) == 0 {
		return rules
	}
	layer := layerKind
	if layerName != "" {
		layer = layerKind + ":" + layerName
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tools := append([]string(nil), m[h]...)
		if len(tools) == 0 {
			continue
		}
		slices.Sort(tools)
		rules = append(rules, api.PolicyRule{
			ID:        api.PolicyRuleID(layerKind, layerName, "allow", api.DefaultPolicyDoor, strings.ToLower(strings.TrimSpace(h)), "tools="+strings.Join(tools, ",")),
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    h,
			Layer:     layer,
			Tools:     tools,
			Removable: false,
		})
	}
	return rules
}

func appendMergedModelToolRules(rules []api.PolicyRule, pol *api.Policy) []api.PolicyRule {
	if pol == nil || len(pol.Network.ModelTools) == 0 {
		return rules
	}
	hosts := make([]string, 0, len(pol.Network.ModelTools))
	for h, tools := range pol.Network.ModelTools {
		if len(tools) > 0 {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tools := sortedUniqueModelTools(pol.Network.ModelTools[h])
		if len(tools) == 0 {
			continue
		}
		kind, name, layer := modelToolRuleOrigin(pol.Layers, h)
		rules = append(rules, api.PolicyRule{
			ID:        api.PolicyRuleID(kind, name, "allow", api.DefaultPolicyDoor, strings.ToLower(strings.TrimSpace(h)), "tools="+strings.Join(tools, ",")),
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    h,
			Layer:     layer,
			Tools:     tools,
			Removable: false,
		})
	}
	return rules
}

func modelToolRuleOrigin(layers []api.Layer, host string) (kind, name, layer string) {
	kind = string(api.LayerAll)
	layer = grant.LayerLabel(api.LayerAll, "")
	for _, l := range layers {
		if l.Network == nil || len(l.Network.ModelTools[host]) == 0 {
			continue
		}
		kind = string(l.Kind)
		name = l.Name
		layer = grant.LayerLabel(l.Kind, l.Name)
	}
	return kind, name, layer
}

func sortedUniqueModelTools(in []string) []string {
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

// BuildLocalPolicySnapshot loads config.toml and an optional host entry from
// st, merges the selected offline layers, and assembles an api.PolicySnapshot
// for local inspection (`policy ls` and offline `policy check`).
func BuildLocalPolicySnapshot(_ context.Context, st *Store, hostName, repoOrigin, profile string, now time.Time) (api.PolicySnapshot, error) {
	store := st.orDefault()
	rawSettings, err := store.LoadSettingsRawStrict()
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	var hostPtr *Host
	floor := ""
	if trimmed := strings.TrimSpace(hostName); trimmed != "" {
		h, herr := store.FindHost(trimmed)
		if herr != nil {
			return api.PolicySnapshot{}, herr
		}
		hostPtr = &h
		floor = h.WallFloor
	}
	layers, activeProfile, matchedRepos, err := BuildConfigLayers(rawSettings, hostPtr, repoOrigin, strings.TrimSpace(profile), nil)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{Floor: floor, Now: now})
	if err != nil {
		return api.PolicySnapshot{}, GrantErrToUser(err)
	}
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		Level:        pol.Sandbox.Wall,
		Preset:       pol.Sandbox.Preset,
		LAN:          pol.Network.LAN,
		Unknown:      pol.Network.Unknown,
		Profile:      activeProfile,
		Repo:         repoOrigin,
		RepoSections: matchedRepos,
		Hold:         pol.Network.Hold,
		AskOpen:      pol.Network.AskOpen,
		RefusalLimit: api.HoldRefusalLimit,
		Locks:        pol.Locks,
		ValueSources: pol.ValueSources,
		LockedKeys:   pol.LockedKeys,
		Layers:       pol.Layers,
		Policy:       pol,
	}
	rules := make([]api.PolicyRule, 0, len(pol.Locks)+len(pol.Rules))
	for _, lr := range pol.Locks {
		rules = append(rules, api.PolicyRule{
			ID:        lr.ID,
			Action:    lr.Action,
			Door:      lr.Door,
			Target:    lr.Target,
			Layer:     "lock:" + grant.LayerLabel(lr.Layer, lr.LayerName),
			Removable: false,
		})
	}
	for _, r := range pol.Rules {
		rules = append(rules, api.PolicyRule{
			ID:        r.ID,
			Action:    r.Action,
			Door:      r.Door,
			Target:    r.Target,
			Layer:     grant.LayerLabel(r.Layer, r.LayerName),
			Tools:     slices.Clone(r.Tools),
			Removable: true,
		})
	}
	rules = appendMergedModelToolRules(rules, pol)
	slices.SortStableFunc(rules, func(a, b api.PolicyRule) int {
		if a.Door != b.Door {
			return strings.Compare(a.Door, b.Door)
		}
		if a.Action != b.Action {
			if a.Action == "deny" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	snap.Rules = rules
	return snap, nil
}
