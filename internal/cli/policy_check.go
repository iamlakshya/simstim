package cli

import (
	"context"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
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
		if err := drainPolicyOnContact(ctx, h, conn); err != nil {
			return err
		}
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
	ew := &errWriter{w: ioOf(cmd).Out}
	printPolicyCheck(ew, dec)
	return ew.err
}

func localPolicyMergedSnapshot(cmd *cobra.Command, hostName, repo, profile string) (api.PolicySnapshot, error) {
	resolvedRepo, err := resolvePolicyRepoFlag(cmd.Context(), repo)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return client.BuildLocalPolicySnapshot(cmd.Context(), storeOf(cmd), hostName, resolvedRepo, profile, time.Now())
}
