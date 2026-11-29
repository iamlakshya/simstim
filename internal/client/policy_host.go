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
	s, err := LoadSettingsRawStrict()
	if err != nil {
		return "", "", false, err
	}
	h, err := FindHost(hostName)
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
	ruleID = api.PolicyRuleID(string(api.LayerHost), h.Name, action, door, chk.Canonical, "")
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
	if err := SaveHost(ctx, h); err != nil {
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
	h, err := FindHost(hostName)
	if err != nil {
		return "", err
	}
	if h.Network == nil {
		return "", &UserError{
			Msg:  fmt.Sprintf("no rule matching %q in host:%s", want, h.Name),
			Hint: brand.Name + " policy ls --host " + h.Name,
			Code: "rule_not_found",
			Kind: KindNotFound,
		}
	}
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
			if err := SaveHost(ctx, h); err != nil {
				return "", err
			}
			return removedTarget, nil
		}
	}
	return "", &UserError{
		Msg:  fmt.Sprintf("no rule matching %q in host:%s", want, h.Name),
		Hint: brand.Name + " policy ls --host " + h.Name,
		Code: "rule_not_found",
		Kind: KindNotFound,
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
