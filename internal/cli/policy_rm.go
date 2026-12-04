package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/schema"
)

func policyRmCmd() *cobra.Command {
	var layer policyLayerOpts
	var dryRun, asJSON bool
	cmd := &cobra.Command{
		Use:   "rm <rule>",
		Short: "Remove a rule from one policy layer",
		Example: "  " + brand.Name + " policy rm api.example.com --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy rm api.stripe.com --repo github.com/acme/api\n" +
			"  " + brand.Name + " policy rm paste.example.net --all",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			chosen, err := resolvePolicyLayer(cmd.Context(), layer, "rm", "", args[0])
			if err != nil {
				return err
			}
			if _, err := storeOf(cmd).LoadSettingsRawStrict(); err != nil {
				return err
			}
			if chosen.kind == "session" {
				return runPolicyRmSession(cmd, chosen, args[0], dryRun, asJSON)
			}
			return runPolicyRmFile(cmd, chosen, args[0], dryRun, asJSON)
		},
	}
	addIn(cmd, &layer.in, "remove from this running session")
	addHostFlag(cmd, &layer.host, "remove from [host.network] in hosts.toml")
	cmd.Flags().StringVar(&layer.repo, "repo", "", "remove from [repos.\"<name>\"] in config.toml (use . for this repository)")
	addProfile(cmd, &layer.profile, "remove from [profiles.<name>] in config.toml")
	addAll(cmd, &layer.all, "remove from [network] in config.toml")
	addDryRun(cmd, &dryRun, "show what would be removed without writing or sending it")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyRmSession(cmd *cobra.Command, chosen resolvedLayer, target string, dryRun, asJSON bool) error {
	return withSession(cmd, chosen.name, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if dryRun {
			snap, err := conn.PolicyList(ctx, s.ID)
			if err != nil {
				return err
			}
			matched, err := matchSessionPolicyRuleRemoval(snap, h.Name, s.ID, nameOf(*s), target)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, schema.PolicyRemoveResult{
					V:       schema.Version,
					DryRun:  true,
					Target:  target,
					Removed: matched,
					Layer:   chosen.label(),
				})
			}
			say(cmd, "Would remove %s from %s/%s.\n", shown(matched), shown(h.Name), shown(nameOf(*s)))
			return nil
		}
		if err := drainPolicyOnContact(ctx, h, conn); err != nil {
			return err
		}
		snap, err := conn.PolicyRemove(ctx, s.ID, target)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSONCmd(cmd, mapPolicySnapshot(snap))
		}
		say(cmd, "Removed %s from %s/%s.\n", shown(target), shown(h.Name), shown(nameOf(*s)))
		return nil
	})
}

func matchSessionPolicyRuleRemoval(snap api.PolicySnapshot, hostName, sessID, sessName, idOrTarget string) (string, error) {
	key := strings.TrimSpace(idOrTarget)
	if key == "" {
		return "", &client.UserError{
			Msg:  "rule ID or target is empty",
			Hint: "Pass a rule ID or target from " + brand.Name + " policy ls.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	for _, lk := range snap.Locks {
		if sessionRuleMatches(lk.ID, lk.Door, lk.Target, key) {
			return "", &client.UserError{
				Msg:  fmt.Sprintf("%q is a lock and cannot be removed from a session", lk.Target),
				Hint: "Edit [lock] in config.toml or hosts.toml.",
				Code: "policy_locked",
				Kind: client.KindRefused,
			}
		}
	}
	for _, r := range snap.Rules {
		if strings.HasPrefix(r.Layer, "lock") && sessionRuleMatches(r.ID, r.Door, r.Target, key) {
			return "", &client.UserError{
				Msg:  fmt.Sprintf("%q is a lock and cannot be removed from a session", r.Target),
				Hint: "Edit [lock] in config.toml or hosts.toml.",
				Code: "policy_locked",
				Kind: client.KindRefused,
			}
		}
	}
	for _, r := range snap.Rules {
		if r.Layer != "session" && r.Layer != "once" {
			continue
		}
		if sessionRuleMatches(r.ID, r.Door, r.Target, key) {
			if r.Target != "" {
				return r.Target, nil
			}
			return key, nil
		}
	}
	targetRef := sessID
	if targetRef == "" {
		targetRef = sessName
	}
	return "", &client.UserError{
		Msg:  fmt.Sprintf("no session rule matching %q in %s/%s", key, shown(hostName), shown(sessName)),
		Hint: fmt.Sprintf("%s policy ls --in %s", brand.Name, client.CommandTarget(hostName, targetRef)),
		Code: "rule_not_found",
		Kind: client.KindNotFound,
	}
}

func sessionRuleMatches(id, door, target, key string) bool {
	if id != "" && id == key {
		return true
	}
	if target == "" {
		return false
	}
	if target == key {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(door), string(api.DoorPush)) {
		_, _, canonTarget, errT := api.NormalizePushRepo(target)
		_, _, canonKey, errK := api.NormalizePushRepo(key)
		if errT == nil && errK == nil {
			return canonTarget == canonKey
		}
		return false
	}
	return grant.NormalizeRuleTarget(target) == grant.NormalizeRuleTarget(key)
}

func runPolicyRmFile(cmd *cobra.Command, chosen resolvedLayer, target string, dryRun, asJSON bool) error {
	if !dryRun {
		unlock, err := client.LockPolicy(cmd.Context())
		if err != nil {
			return err
		}
		defer unlock()
	}
	var (
		removed  string
		err      error
		fileName string
	)
	if chosen.kind == "host" {
		fileName = "hosts.toml"
		removed, err = client.RemoveHostPolicyRule(cmd.Context(), chosen.name, target, dryRun)
	} else {
		fileName = "config.toml"
		removed, err = client.RemoveConfigPolicyRule(cmd.Context(), chosen.kind, chosen.name, target, dryRun)
	}
	if err != nil {
		return err
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRemoveResult{V: schema.Version, DryRun: true, Removed: removed, Layer: chosen.label()})
		}
		say(cmd, "Would remove %s from %s (%s). No files written.\n", shown(removed), shown(chosen.label()), fileName)
		return nil
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: chosen.kind, Name: chosen.name})
	return finishPolicyFilePush(cmd, asJSON, pushRes, pushErr, schema.PolicyRemoveResult{
		V:         schema.Version,
		Removed:   removed,
		Layer:     chosen.label(),
		When:      "now",
		Updated:   mapPolicyPushUpdates(pushRes.Updated),
		Failed:    mapPolicyPushFailures(pushRes.Failed),
		Unreached: pushRes.Unreached,
	}, fmt.Sprintf("Removed %s from %s (%s).", shown(removed), shown(chosen.label()), fileName))
}

func policyRefuseCmd() *cobra.Command {
	var in string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "refuse <request-id>",
		Short: "Refuse one held network request by its opaque ID",
		Example: "  " + brand.Name + " policy refuse h1 --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy refuse h1 --in my-vps/auth-fix --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := storeOf(cmd).LoadSettingsRawStrict(); err != nil {
				return err
			}
			if strings.TrimSpace(in) == "" {
				return &client.UserError{
					Msg:  "say which session holds this request",
					Hint: fmt.Sprintf("%s policy refuse %s --in my-vps/auth-fix", brand.Name, client.ShellWord(args[0])),
					Code: "layer_missing",
					Kind: client.KindNeedsAnswer,
				}
			}
			return withSession(cmd, in, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				if err := drainPolicyOnContact(ctx, h, conn); err != nil {
					return err
				}
				snap, err := conn.PolicyRefuse(ctx, s.ID, args[0])
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, mapPolicySnapshot(snap))
				}
				say(cmd, "Refused %s in %s/%s.\n", shown(args[0]), shown(h.Name), shown(nameOf(*s)))
				return nil
			})
		},
	}
	addIn(cmd, &in, "the session that holds the request")
	addJSON(cmd, &asJSON)
	return cmd
}
