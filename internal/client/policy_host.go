package client

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

// AddHostPolicyRule validates locks and host trust, then writes a network allow
// or deny target into the named host's [host.network] table in hosts.toml.
func AddHostPolicyRule(ctx context.Context, hostName, action, door, rawTarget string, allowIDN, dryRun bool) (ruleID string, target string, added bool, err error) {
	if action != "allow" && action != "deny" {
		return "", "", false, &UserError{Msg: fmt.Sprintf("unsupported policy action %q", action), Hint: "Use allow or deny.", Code: "bad_value", Kind: KindUsage}
	}
	if door == "" {
		door = string(api.DoorNet)
	}
	chk, err := grant.CheckDoorTarget(door, rawTarget, action == "deny", allowIDN)
	if err != nil {
		return "", "", false, targetErrToUser(err)
	}
	st := storeFromContext(ctx)
	s, err := st.LoadSettingsRawStrict()
	if err != nil {
		return "", "", false, err
	}
	if !dryRun && ValidHostName(hostName) {
		unlock, lerr := st.LockHost(ctx, hostName, "policy edit")
		if lerr != nil {
			return "", "", false, lerr
		}
		defer unlock()
	}
	h, err := st.FindHost(hostName)
	if err != nil {
		return "", "", false, err
	}
	if door == string(api.DoorNet) && action == "allow" {
		if gerr := grant.CheckHostGrantGate(chk, h.Trusted); gerr != nil {
			return "", "", false, targetErrToUser(gerr)
		}
	}
	if err := CheckConfigLayerLock(s, &h, api.LayerHost, h.Name, action, door, chk.Canonical); err != nil {
		return "", "", false, err
	}
	if door != string(api.DoorNet) {
		return "", "", false, &UserError{
			Msg:  "file layers do not store " + door + " rules directly",
			Hint: "Use --in <host>/<session> for live door rules, or edit hosts.toml directly.",
			Code: "bad_door",
			Kind: KindUsage,
		}
	}
	prev := h
	ruleID = api.PolicyRuleID(string(api.LayerHost), h.Name, action, door, chk.Canonical, "")
	h.Network = clonePolicyNetwork(h.Network)
	if h.Network == nil {
		h.Network = &PolicyNetwork{}
	}
	listPtr := &h.Network.Allow
	if action == "deny" {
		listPtr = &h.Network.Deny
	}
	if !slices.Contains(*listPtr, chk.Canonical) {
		*listPtr = append(*listPtr, chk.Canonical)
		added = true
	}
	if dryRun || !added {
		return ruleID, chk.Canonical, added, nil
	}
	if err := st.SaveHostIfUnchanged(ctx, &prev, h); err != nil {
		return "", "", false, err
	}
	return ruleID, chk.Canonical, true, nil
}

// RemoveHostPolicyRule removes a network rule matching idOrTarget from the
// named host's [host.network] table in hosts.toml.
func RemoveHostPolicyRule(ctx context.Context, hostName, idOrTarget string, dryRun bool) (removedTarget string, err error) {
	want := strings.TrimSpace(idOrTarget)
	if want == "" {
		return "", &UserError{Msg: "rule ID or target is empty", Hint: "Pass a rule ID (such as g7k2m4q) or target.", Code: "bad_value", Kind: KindUsage}
	}
	st := storeFromContext(ctx)
	if !dryRun && ValidHostName(hostName) {
		unlock, lerr := st.LockHost(ctx, hostName, "policy edit")
		if lerr != nil {
			return "", lerr
		}
		defer unlock()
	}
	h, err := st.FindHost(hostName)
	if err != nil {
		return "", err
	}
	if h.Network == nil {
		return "", &UserError{
			Msg:  fmt.Sprintf("no rule matching %q in host:%s", want, h.Name),
			Hint: brand.Name + " policy ls --host " + ShellWord(h.Name),
			Code: "rule_not_found",
			Kind: KindNotFound,
		}
	}
	prev := h
	h.Network = clonePolicyNetwork(h.Network)
	pairs := []struct {
		action string
		list   *[]string
	}{
		{"allow", &h.Network.Allow},
		{"deny", &h.Network.Deny},
	}
	if matchPair, matchIdx, ok := findHostPolicyRuleMatch(h.Name, pairs, want); ok {
		removedTarget = (*matchPair)[matchIdx]
		out := make([]string, 0, len(*matchPair)-1)
		out = append(out, (*matchPair)[:matchIdx]...)
		out = append(out, (*matchPair)[matchIdx+1:]...)
		*matchPair = out
		if dryRun {
			return removedTarget, nil
		}
		if err := st.SaveHostIfUnchanged(ctx, &prev, h); err != nil {
			return "", err
		}
		return removedTarget, nil
	}
	return "", &UserError{
		Msg:  fmt.Sprintf("no rule matching %q in host:%s", want, h.Name),
		Hint: brand.Name + " policy ls --host " + ShellWord(h.Name),
		Code: "rule_not_found",
		Kind: KindNotFound,
	}
}

func findHostPolicyRuleMatch(hostName string, pairs []struct {
	action string
	list   *[]string
}, want string) (*[]string, int, bool) {
	for _, pair := range pairs {
		for i, entry := range *pair.list {
			if entry == want {
				return pair.list, i, true
			}
		}
	}
	var (
		matchList *[]string
		matchIdx  = -1
		idMatches int
	)
	for _, pair := range pairs {
		for i, entry := range *pair.list {
			fullID := api.PolicyRuleFullID(string(api.LayerHost), hostName, pair.action, string(api.DoorNet), entry, "")
			if api.PolicyRuleIDMatches(fullID, want) {
				idMatches++
				matchList = pair.list
				matchIdx = i
			}
		}
	}
	if idMatches == 1 {
		return matchList, matchIdx, true
	}
	for _, pair := range pairs {
		for i, entry := range *pair.list {
			if strings.EqualFold(entry, want) {
				return pair.list, i, true
			}
		}
	}
	return nil, -1, false
}

func clonePolicyNetwork(nw *PolicyNetwork) *PolicyNetwork {
	if nw == nil {
		return nil
	}
	cp := *nw
	cp.Allow = slices.Clone(nw.Allow)
	cp.Deny = slices.Clone(nw.Deny)
	cp.Push = slices.Clone(nw.Push)
	cp.LAN = cloneBoolPtr(nw.LAN)
	cp.ModelBudget = cloneInt64Ptr(nw.ModelBudget)
	if len(nw.ModelTools) > 0 {
		cp.ModelTools = make(map[string][]string, len(nw.ModelTools))
		for k, v := range nw.ModelTools {
			cp.ModelTools[k] = slices.Clone(v)
		}
	}
	return &cp
}

func targetErrToUser(err error) error {
	if te, ok := grant.IsTargetError(err); ok {
		kind := KindUsage
		switch te.Code {
		case "grant_refused", "grant_wildcard", "grant_idn", "grant_public":
			kind = KindRefused
		}
		return &UserError{Msg: te.Message, Hint: te.Hint, Code: te.Code, Kind: kind}
	}
	return err
}
