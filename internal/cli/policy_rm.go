package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
			switch chosen.kind {
			case "session":
				return runPolicyRmSession(cmd, chosen, args[0], dryRun, asJSON)
			case "host":
				return runPolicyRmHost(cmd, chosen, args[0], dryRun, asJSON)
			default:
				return runPolicyRmConfig(cmd, chosen, args[0], dryRun, asJSON)
			}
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
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRemoveResult{V: schema.Version, DryRun: true, Target: target, Layer: chosen.label()})
		}
		say(cmd, "Would remove %s from %s.\n", shown(target), shown(chosen.name))
		return nil
	}
	return withSession(cmd, chosen.name, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		drainPolicyOnContact(ctx, h, conn)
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

func runPolicyRmHost(cmd *cobra.Command, chosen resolvedLayer, target string, dryRun, asJSON bool) error {
	if !dryRun {
		unlock, err := client.LockPolicy(cmd.Context())
		if err != nil {
			return err
		}
		defer unlock()
	}
	removed, err := client.RemoveHostPolicyRule(cmd.Context(), chosen.name, target, dryRun)
	if err != nil {
		return err
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRemoveResult{V: schema.Version, DryRun: true, Removed: removed, Layer: chosen.label()})
		}
		say(cmd, "Would remove %s from %s (hosts.toml). No files written.\n", shown(removed), shown(chosen.label()))
		return nil
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: "host", Name: chosen.name})
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, schema.PolicyRemoveResult{
			V:         schema.Version,
			Removed:   removed,
			Layer:     chosen.label(),
			When:      "now",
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
	say(cmd, "Removed %s from %s (hosts.toml).\n", shown(removed), shown(chosen.label()))
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(pushErr, pushRes.Failed)
}

func runPolicyRmConfig(cmd *cobra.Command, chosen resolvedLayer, target string, dryRun, asJSON bool) error {
	if !dryRun {
		unlock, err := client.LockPolicy(cmd.Context())
		if err != nil {
			return err
		}
		defer unlock()
	}
	removed, err := client.RemoveConfigPolicyRule(cmd.Context(), chosen.kind, chosen.name, target, dryRun)
	if err != nil {
		return err
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyRemoveResult{V: schema.Version, DryRun: true, Removed: removed, Layer: chosen.label()})
		}
		say(cmd, "Would remove %s from %s (config.toml). No files written.\n", shown(removed), shown(chosen.label()))
		return nil
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: chosen.kind, Name: chosen.name})
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, schema.PolicyRemoveResult{
			V:         schema.Version,
			Removed:   removed,
			Layer:     chosen.label(),
			When:      "now",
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
	say(cmd, "Removed %s from %s (config.toml).\n", shown(removed), shown(chosen.label()))
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(pushErr, pushRes.Failed)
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
				drainPolicyOnContact(ctx, h, conn)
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
