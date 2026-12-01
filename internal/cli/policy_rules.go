package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/schema"
)

func runSessionPolicyRule(cmd *cobra.Command, addr, action, door, target string, hostChk grant.HostCheckResult, once, hasFor bool, forDur time.Duration, tools []string, dryRun, asJSON bool) error {
	var expiresAt *time.Time
	if hasFor {
		t := time.Now().UTC().Add(forDur)
		expiresAt = &t
	}
	if dryRun {
		mode := ""
		if len(tools) > 0 {
			mode = "tools=" + strings.Join(tools, ",")
		}
		rule := api.PolicyRule{
			ID:        api.PolicyRuleID("session", "", action, door, target, mode),
			Action:    action,
			Door:      door,
			Target:    target,
			Layer:     "session",
			ExpiresAt: expiresAt,
			Tools:     tools,
		}
		if once {
			rule.Once = 1
		}
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRuleResult{V: schema.Version, DryRun: true, Rule: mapPolicyRule(rule)})
		}
		say(cmd, "Would %s %s (%s) in %s.\n", action, shown(formatDoorTarget(door, target, tools)), rule.ID, shown(addr))
		return nil
	}
	return withSession(cmd, addr, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		drainPolicyOnContact(ctx, h, conn)
		if door == api.DefaultPolicyDoor && action == "allow" {
			if gerr := grant.CheckHostGrantGate(hostChk, h.Trusted); gerr != nil {
				return grantErrToUser(gerr)
			}
		}
		res, err := conn.PolicyAdd(ctx, api.PolicyAddArgs{
			ID:        s.ID,
			Action:    action,
			Door:      door,
			Target:    target,
			Once:      once,
			ExpiresAt: expiresAt,
			Tools:     tools,
			Source:    "cli",
		})
		if err != nil {
			return err
		}
		if asJSON {
			return printJSONCmd(cmd, mapPolicyRuleResult(res))
		}
		scope := "for this session"
		if once {
			scope = "once"
		} else if hasFor {
			scope = "for " + forDur.String()
		}
		verb := "Allowed"
		if action == "deny" {
			verb = "Denied"
		}
		say(cmd, "%s %s (%s) on %s/%s %s.\n", verb, shown(formatDoorTarget(door, res.Rule.Target, res.Rule.Tools)), res.Rule.ID, shown(h.Name), shown(nameOf(*s)), scope)
		return nil
	})
}

func runHostPolicyRule(cmd *cobra.Command, chosen resolvedLayer, action, door, target string, allowIDN, dryRun, asJSON bool) error {
	if !dryRun {
		unlock, err := client.LockPolicy(cmd.Context())
		if err != nil {
			return err
		}
		defer unlock()
	}
	ruleID, canon, _, err := client.AddHostPolicyRule(cmd.Context(), chosen.name, action, door, target, allowIDN, dryRun)
	if err != nil {
		return err
	}
	rule := api.PolicyRule{
		ID:     ruleID,
		Action: action,
		Door:   door,
		Target: canon,
		Layer:  chosen.label(),
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRuleResult{V: schema.Version, DryRun: true, Rule: mapPolicyRule(rule)})
		}
		say(cmd, "Would %s %s (%s) in %s. No files written.\n", action, shown(formatDoorTarget(door, canon, nil)), ruleID, shown(chosen.label()))
		return nil
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: "host", Name: chosen.name})
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, schema.PolicyRuleResult{
			V:         schema.Version,
			Rule:      mapPolicyRule(rule),
			When:      policyDoorWhen(door),
			Updated:   mapPolicyPushUpdates(pushRes.Updated),
			Failed:    mapPolicyPushFailures(pushRes.Failed),
			Unreached: pushRes.Unreached,
		}); err != nil {
			return err
		}
		if len(pushRes.Failed) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	verb := "Allowed"
	if action == "deny" {
		verb = "Denied"
	}
	say(cmd, "%s %s (%s) in %s (hosts.toml).\n", verb, shown(canon), ruleID, shown(chosen.label()))
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(pushErr, pushRes.Failed)
}

func runConfigPolicyRule(cmd *cobra.Command, rawSettings client.Settings, chosen resolvedLayer, action, door, target string, dryRun, asJSON bool) error {
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	if err := client.CheckConfigLayerLock(rawSettings, nil, api.LayerKind(chosen.kind), chosen.name, action, door, target); err != nil {
		return err
	}
	if door == string(api.DoorPush) && action != "allow" {
		return &client.UserError{
			Msg:  "push grants are refused by default in config layers",
			Hint: fmt.Sprintf("Remove an existing push rule with %s policy rm %s %s.", brand.Name, client.ShellWord(target), chosen.flagHint()),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if door != api.DefaultPolicyDoor && door != string(api.DoorPush) {
		return &client.UserError{
			Msg:  "file layers do not store " + door + " rules directly",
			Hint: "Use --in <host>/<session> for live door rules, or edit config.toml directly.",
			Code: "bad_door",
			Kind: client.KindUsage,
		}
	}
	if dryRun {
		rule := api.PolicyRule{
			ID:     api.PolicyRuleID(chosen.kind, chosen.name, action, door, target, ""),
			Action: action,
			Door:   door,
			Target: target,
			Layer:  chosen.label(),
		}
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRuleResult{V: schema.Version, DryRun: true, Rule: mapPolicyRule(rule)})
		}
		say(cmd, "Would %s %s (%s) in %s. No files written.\n", action, shown(formatDoorTarget(door, target, nil)), rule.ID, shown(chosen.label()))
		return nil
	}
	unlock, err := client.LockPolicy(cmd.Context())
	if err != nil {
		return err
	}
	defer unlock()
	ruleID, _, err := client.AddConfigPolicyDoorRule(cmd.Context(), chosen.kind, chosen.name, action, door, target)
	if err != nil {
		return err
	}
	rule := api.PolicyRule{
		ID:     ruleID,
		Action: action,
		Door:   door,
		Target: target,
		Layer:  chosen.label(),
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: chosen.kind, Name: chosen.name})
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, schema.PolicyRuleResult{
			V:         schema.Version,
			Rule:      mapPolicyRule(rule),
			When:      policyDoorWhen(door),
			Updated:   mapPolicyPushUpdates(pushRes.Updated),
			Failed:    mapPolicyPushFailures(pushRes.Failed),
			Unreached: pushRes.Unreached,
		}); err != nil {
			return err
		}
		if len(pushRes.Failed) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	verb := "Allowed"
	if action == "deny" {
		verb = "Denied"
	}
	say(cmd, "%s %s (%s) in %s (config.toml).\n", verb, shown(formatDoorTarget(door, target, nil)), ruleID, shown(chosen.label()))
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(pushErr, pushRes.Failed)
}

func formatDoorTarget(door, target string, tools []string) string {
	out := target
	if door != "" && door != api.DefaultPolicyDoor {
		out = door + " " + target
	}
	if len(tools) > 0 {
		out += " [tools: " + strings.Join(tools, ",") + "]"
	}
	return out
}

func policyDoorWhen(door string) string {
	if door == "" || door == api.DefaultPolicyDoor || door == string(api.DoorPush) || door == string(api.DoorPort) {
		return "now"
	}
	return "next_start"
}
