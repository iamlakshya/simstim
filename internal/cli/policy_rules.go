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
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/schema"
)

func runSessionPolicyRule(cmd *cobra.Command, addr, action, door, target string, hostChk grant.HostCheckResult, once, hasFor bool, forDur time.Duration, tools []string, dryRun, asJSON bool) error {
	var expiresAt *time.Time
	if hasFor {
		t := time.Now().UTC().Add(forDur)
		expiresAt = &t
	}
	st := storeOf(cmd)
	return withSession(cmd, addr, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if !dryRun {
			if err := drainPolicyOnContact(ctx, h, conn); err != nil {
				return err
			}
		}
		if door == api.DefaultPolicyDoor && action == "allow" {
			if gerr := grant.CheckHostGrantGate(hostChk, h.Trusted); gerr != nil {
				return grantErrToUser(gerr)
			}
		}
		if dryRun {
			return previewSessionPolicyRule(ctx, cmd, st, h, conn, s, action, door, target, once, expiresAt, tools, asJSON)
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
		scope := sessionRuleScopeLabel(once, hasFor, forDur)
		say(cmd, "%s %s (%s) on %s/%s %s.\n", policyActionVerb(action), shown(formatDoorTarget(door, res.Rule.Target, res.Rule.Tools)), res.Rule.ID, shown(h.Name), shown(nameOf(*s)), scope)
		return nil
	})
}

func previewSessionPolicyRule(ctx context.Context, cmd *cobra.Command, st *client.Store, h client.Host, conn *client.Conn, s *client.Session, action, door, target string, once bool, expiresAt *time.Time, tools []string, asJSON bool) error {
	snap, err := conn.PolicyList(ctx, s.ID)
	if err != nil {
		return err
	}
	if err := checkSessionDryRunLocks(st, h, snap, action, door, target); err != nil {
		return err
	}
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
	say(cmd, "Would %s %s (%s) in %s/%s.\n", action, shown(formatDoorTarget(door, target, tools)), rule.ID, shown(h.Name), shown(nameOf(*s)))
	return nil
}

func sessionRuleScopeLabel(once, hasFor bool, forDur time.Duration) string {
	if once {
		return "once"
	}
	if hasFor {
		return "for " + forDur.String()
	}
	return "for this session"
}

func checkSessionDryRunLocks(st *client.Store, h client.Host, snap api.PolicySnapshot, action, door, target string) error {
	if action != "allow" || door != api.DefaultPolicyDoor {
		return nil
	}
	if rawSettings, err := st.LoadSettingsRawStrict(); err == nil {
		if lerr := client.CheckConfigLayerLock(rawSettings, &h, api.LayerSession, "", action, door, target); lerr != nil {
			return lerr
		}
	}
	if len(snap.Locks) == 0 {
		return nil
	}
	cand, err := grant.ParseNetRule(target, false)
	if err != nil {
		return &client.UserError{
			Msg:  "invalid network target: " + err.Error(),
			Hint: "Check the rule target.",
			Code: "bad_rule",
			Kind: client.KindUsage,
		}
	}
	var lockRules []grant.NetRule
	for _, lk := range snap.Locks {
		if lk.Door != "" && lk.Door != api.DefaultPolicyDoor {
			continue
		}
		if nr, perr := grant.ParseNetRule(lk.Target, true); perr == nil {
			lockRules = append(lockRules, nr)
		}
	}
	if matched, rawLock := grant.MatchesAnyNetLock(lockRules, cand); matched {
		return &client.UserError{
			Msg:  fmt.Sprintf("%q is blocked by lock %q", target, rawLock),
			Hint: "Edit [lock] in config.toml or hosts.toml to lift the lock.",
			Code: "policy_locked",
			Kind: client.KindRefused,
		}
	}
	return nil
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
	return finishPolicyFilePush(cmd, asJSON, pushRes, pushErr, schema.PolicyRuleResult{
		V:         schema.Version,
		Rule:      mapPolicyRule(rule),
		When:      policyDoorWhen(door),
		Updated:   mapPolicyPushUpdates(pushRes.Updated),
		Failed:    mapPolicyPushFailures(pushRes.Failed),
		Unreached: pushRes.Unreached,
	}, fmt.Sprintf("%s %s (%s) in %s (hosts.toml).", policyActionVerb(action), shown(formatDoorTarget(door, canon, nil)), ruleID, shown(chosen.label())))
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
	engRes, err := appFrom(cmd).engine.AddConfigPolicyRule(cmd.Context(), engine.AddConfigPolicyRuleRequest{
		LayerKind: chosen.kind,
		LayerName: chosen.name,
		Action:    action,
		Door:      door,
		Target:    target,
	})
	if err != nil {
		return err
	}
	rule := api.PolicyRule{
		ID:     engRes.RuleID,
		Action: action,
		Door:   door,
		Target: target,
		Layer:  chosen.label(),
	}
	// Pass only independent push/persistence errors (engRes.PushOpErr) as
	// pushErr; when only per-sandbox failures occurred (PushOpErr == nil &&
	// len(Failed) > 0), finishPolicyFilePush emits the JSON payload with
	// Failed populated and still exits 1.
	return finishPolicyFilePush(cmd, asJSON, engRes.Push, engRes.PushOpErr, schema.PolicyRuleResult{
		V:         schema.Version,
		Rule:      mapPolicyRule(rule),
		When:      policyDoorWhen(door),
		Updated:   mapPolicyPushUpdates(engRes.Push.Updated),
		Failed:    mapPolicyPushFailures(engRes.Push.Failed),
		Unreached: engRes.Push.Unreached,
	}, fmt.Sprintf("%s %s (%s) in %s (config.toml).", policyActionVerb(action), shown(formatDoorTarget(door, target, nil)), engRes.RuleID, shown(chosen.label())))
}

func policyActionVerb(action string) string {
	if action == "deny" {
		return "Denied"
	}
	return "Allowed"
}

func finishPolicyFilePush(cmd *cobra.Command, asJSON bool, pushRes client.PolicyPushResult, pushErr error, payload any, summary string) error {
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, payload); err != nil {
			return err
		}
		if len(pushRes.Failed) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	say(cmd, "%s\n", summary)
	if pushErr != nil && len(pushRes.Unreached) > 0 {
		noUnreached := pushRes
		noUnreached.Unreached = nil
		reportPolicyPushResult(cmd, noUnreached)
		say(cmd, "Could not reach %s; pending retry state could not be saved.\n", strings.Join(pushRes.Unreached, ", "))
	} else {
		reportPolicyPushResult(cmd, pushRes)
	}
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
