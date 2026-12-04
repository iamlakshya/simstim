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
	for _, pair := range []struct {
		action string
		list   *[]string
	}{
		{"allow", &h.Network.Allow},
		{"deny", &h.Network.Deny},
	} {
		out := make([]string, 0, len(*pair.list))
		for _, entry := range *pair.list {
			id := api.PolicyRuleID(string(api.LayerHost), h.Name, pair.action, string(api.DoorNet), entry, "")
			if removedTarget == "" && (entry == want || strings.EqualFold(entry, want) || id == want) {
				removedTarget = entry
				continue
			}
			out = append(out, entry)
		}
		if removedTarget != "" {
			*pair.list = out
			if dryRun {
				return removedTarget, nil
			}
			if err := st.SaveHostIfUnchanged(ctx, &prev, h); err != nil {
				return "", err
			}
			return removedTarget, nil
		}
	}
	return "", &UserError{
		Msg:  fmt.Sprintf("no rule matching %q in host:%s", want, h.Name),
		Hint: brand.Name + " policy ls --host " + ShellWord(h.Name),
		Code: "rule_not_found",
		Kind: KindNotFound,
	}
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

func validateConfigPolicyRule(action, door, target string) (key, canonical string, err error) {
	switch door {
	case api.DefaultPolicyDoor:
		chk, cerr := grant.CheckDoorTarget(door, target, action == "deny", false)
		if cerr != nil {
			return "", "", targetErrToUser(cerr)
		}
		return action, chk.Canonical, nil
	case string(api.DoorPush):
		if action != "allow" {
			return "", "", &UserError{
				Msg:  "push grants are refused by default in config layers",
				Hint: fmt.Sprintf("Remove an existing push rule with %s policy rm %s.", brand.Name, ShellWord(target)),
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		_, _, canonPush, perr := api.NormalizePushRepo(target)
		if perr != nil {
			return "", "", &UserError{
				Msg:  perr.Error(),
				Hint: "Pass a repository such as github.com/owner/repo.",
				Code: "bad_rule",
				Kind: KindUsage,
			}
		}
		return "push", canonPush, nil
	default:
		return "", "", &UserError{
			Msg:  fmt.Sprintf("unsupported policy door %q", door),
			Hint: "Use net or push.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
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
