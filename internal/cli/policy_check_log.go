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

func policyLongText() string {
	return "Inspect and edit sandbox policy rules across all six policy layers.\n\n" +
		"Layers (broadest first):\n" +
		"  1. built-in    Presets, the agent table and refused address ranges\n" +
		"  2. all         Top level of config.toml (--all)\n" +
		"  3. host        Host entry in hosts.toml (--host <host>)\n" +
		"  4. repository  [repos.\"<origin>\"] in config.toml (--repo <origin>|.)\n" +
		"  5. profile     [profiles.<name>] in config.toml (--profile <name>)\n" +
		"  6. session     Flags of new and live rules (--in <host>/<session>)\n\n" +
		"Rules of precedence:\n" +
		"  - Narrower layers override broader ones for values (preset, unknown).\n" +
		"  - Any matching deny beats any matching allow across the policy.\n" +
		"  - Lists add up across layers; prefix ! to drop an inherited item.\n" +
		"  - Locks in [lock] and [host.lock] win over narrower layers.\n\n" +
		"Examples:\n" +
		"  " + brand.Name + " policy allow api.stripe.com --in my-vps/auth-fix --for 1h\n" +
		"  " + brand.Name + " policy allow api.example.com --repo .\n" +
		"  " + brand.Name + " policy deny pastebin.com --all\n" +
		"  " + brand.Name + " policy check api.stripe.com --host my-vps --profile untrusted"
}

func policyCheckCmd() *cobra.Command {
	var in, hostName, repo, profile, agent string
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:   "check [<door>] <target>",
		Short: "Show which rule and layer decide a target",
		Long: "Evaluates a destination or door target against a session (--in) or a merged\n" +
			"set of config layers (--host, --repo, --profile, --all) and prints the deciding\n" +
			"rule and layer, including refused address ranges and gateway-only model hosts,\n" +
			"or the unknown action when no rule matches. Pass --in <host>/<session> to ask\n" +
			"the session's egress process directly, including checks against the host's own\n" +
			"interface addresses.",
		Example: "  " + brand.Name + " policy check api.stripe.com --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy check 169.254.169.254 --host my-vps\n" +
			"  " + brand.Name + " policy check api.stripe.com --host my-vps --profile untrusted\n" +
			"  " + brand.Name + " policy check pastebin.com --all --json",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkPolicyInspectFlags(in, hostName, repo, profile, all); err != nil {
				return err
			}
			if _, err := storeOf(cmd).LoadSettingsRawStrict(); err != nil {
				return err
			}
			door, target, err := parseDoorAndTarget(args)
			if err != nil {
				return err
			}
			if strings.TrimSpace(in) != "" {
				return runPolicyCheckSession(cmd, in, door, target, agent, asJSON)
			}
			snap, err := localPolicyMergedSnapshot(cmd, hostName, repo, profile)
			if err != nil {
				return err
			}
			return emitPolicyCheckDecision(cmd, grant.Decide(grant.PolicyFromSnapshot(snap), door, target, agent, time.Now()), asJSON)
		},
	}
	addIn(cmd, &in, "check against this session (<host>/<session>)")
	addHostFlag(cmd, &hostName, "include a host layer from hosts.toml")
	cmd.Flags().StringVar(&repo, "repo", "", "include a [repos.\"<name>\"] layer from config.toml (use . for this repository)")
	addProfile(cmd, &profile, "include a [profiles.<name>] layer from config.toml")
	addAll(cmd, &all, "check against the top-level config.toml layer")
	cmd.Flags().StringVarP(&agent, "agent", "a", "", "agent name for built-in agent egress rules (when checking offline)")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyCheckSession(cmd *cobra.Command, in, door, target, agent string, asJSON bool) error {
	return withSession(cmd, in, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		drainPolicyOnContact(ctx, h, conn)
		dec, supported, err := conn.PolicyCheck(ctx, api.PolicyCheckArgs{
			ID:     s.ID,
			Door:   door,
			Target: target,
			Agent:  agent,
		})
		if err != nil {
			return err
		}
		if !supported {
			snap, lerr := conn.PolicyList(ctx, s.ID)
			if lerr != nil {
				return lerr
			}
			ag := agent
			if ag == "" {
				ag = snap.Agent
			}
			dec = grant.Decide(grant.PolicyFromSnapshot(snap), door, target, ag, time.Now())
		}
		return emitPolicyCheckDecision(cmd, dec, asJSON)
	})
}

func emitPolicyCheckDecision(cmd *cobra.Command, dec grant.Decision, asJSON bool) error {
	if asJSON {
		return printJSONCmd(cmd, mapPolicyDecision(dec))
	}
	printPolicyCheck(ioOf(cmd).Out, dec)
	return nil
}

func localPolicyMergedSnapshot(cmd *cobra.Command, hostName, repo, profile string) (api.PolicySnapshot, error) {
	resolvedRepo, err := resolvePolicyRepoFlag(cmd.Context(), repo)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return client.BuildLocalPolicySnapshot(cmd.Context(), storeOf(cmd), hostName, resolvedRepo, profile, time.Now())
}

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
