package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func policyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Read and change sandbox policy at any layer",
		Example: "  " + brand.Name + " policy ls --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy allow api.example.com --in my-vps/auth-fix",
	}
	cmd.AddCommand(policyLsCmd(), policyAllowCmd(), policyDenyCmd(), policyRmCmd(), policyRefuseCmd())
	return cmd
}

type policyLayerOpts struct {
	in      string
	repo    string
	profile string
	all     bool
}

type resolvedLayer struct {
	kind string // "session", "repo", "profile", "all"
	name string
}

func (l resolvedLayer) label() string {
	if l.name == "" {
		return l.kind
	}
	return l.kind + ":" + l.name
}

func resolvePolicyLayer(ctx context.Context, o policyLayerOpts, action, target string) (resolvedLayer, error) {
	var picked []resolvedLayer
	if strings.TrimSpace(o.in) != "" {
		picked = append(picked, resolvedLayer{kind: "session", name: strings.TrimSpace(o.in)})
	}
	if strings.TrimSpace(o.repo) != "" {
		repo := strings.TrimSpace(o.repo)
		if repo == "." {
			origin, err := client.RepoOrigin(ctx, ".")
			if err != nil {
				return resolvedLayer{}, err
			}
			repo = origin
		}
		picked = append(picked, resolvedLayer{kind: "repo", name: repo})
	}
	if strings.TrimSpace(o.profile) != "" {
		picked = append(picked, resolvedLayer{kind: "profile", name: strings.TrimSpace(o.profile)})
	}
	if o.all {
		picked = append(picked, resolvedLayer{kind: "all"})
	}
	if len(picked) == 0 {
		exampleTarget := target
		if exampleTarget == "" {
			exampleTarget = "api.example.com"
		}
		return resolvedLayer{}, &client.UserError{
			Msg:  "say where the rule goes: a session, a profile, a repository or all sessions",
			Hint: fmt.Sprintf("%s policy %s %s --in my-vps/auth-fix", brand.Name, action, exampleTarget),
			Code: "layer_missing",
			Kind: client.KindNeedsAnswer,
		}
	}
	if len(picked) > 1 {
		return resolvedLayer{}, &client.UserError{
			Msg:  "pick one policy layer: --in, --repo, --profile or --all",
			Hint: "Pass only one layer flag.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return picked[0], nil
}

func parseDoorAndTarget(args []string) (door, target string, err error) {
	if len(args) == 1 {
		return api.DefaultPolicyDoor, args[0], nil
	}
	door = strings.ToLower(strings.TrimSpace(args[0]))
	if door != api.DefaultPolicyDoor {
		return "", "", &client.UserError{
			Msg:  fmt.Sprintf("unsupported policy door %q", args[0]),
			Hint: "Pass net <host>, or leave out the door for a network host.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return door, args[1], nil
}

func policyLsCmd() *cobra.Command {
	var in, repo, profile string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "Show the merged policy and each value's layer",
		Example: "  " + brand.Name + " policy ls --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy ls --in my-vps/auth-fix --json\n" +
			"  " + brand.Name + " policy ls --profile untrusted",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(in) != "" {
				return withSession(cmd, in, func(ctx context.Context, _ client.Host, conn *client.Conn, s *client.Session) error {
					snap, err := conn.PolicyList(ctx, s.ID)
					if err != nil {
						return err
					}
					if asJSON {
						return printJSON(snap)
					}
					printPolicySnapshot(cmd.OutOrStdout(), snap)
					return nil
				})
			}
			snap, err := localPolicySnapshot(cmd.Context(), repo, profile)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(snap)
			}
			printPolicySnapshot(cmd.OutOrStdout(), snap)
			return nil
		},
	}
	addIn(cmd, &in, "show the live policy and held requests of this session")
	cmd.Flags().StringVar(&repo, "repo", "", "include a [repos.\"<name>\"] layer from config.toml (use . for this repository)")
	addProfile(cmd, &profile, "include a [profiles.<name>] layer from config.toml")
	addJSON(cmd, &asJSON)
	return cmd
}

func policyAllowCmd() *cobra.Command {
	return policyRuleCmd("allow", "Add an allow rule at one policy layer",
		"  "+brand.Name+" policy allow api.example.com --in my-vps/auth-fix\n"+
			"  "+brand.Name+" policy allow api.example.com --in my-vps/auth-fix --once\n"+
			"  "+brand.Name+" policy allow api.stripe.com --repo github.com/acme/api\n"+
			"  "+brand.Name+" policy allow registry.npmjs.org --all")
}

func policyDenyCmd() *cobra.Command {
	return policyRuleCmd("deny", "Add a deny rule at one policy layer",
		"  "+brand.Name+" policy deny paste.example.net --in my-vps/auth-fix\n"+
			"  "+brand.Name+" policy deny paste.example.net --all")
}

func policyRuleCmd(action, short, example string) *cobra.Command {
	var layer policyLayerOpts
	var once, idn, dryRun, asJSON bool
	cmd := &cobra.Command{
		Use:     action + " [<door>] <target>",
		Short:   short,
		Example: example,
		Args:    cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			door, rawTarget, err := parseDoorAndTarget(args)
			if err != nil {
				return err
			}
			norm, err := client.CheckGrantTarget(rawTarget, grant.CheckOptions{
				AllowIDN: idn,
				IsDeny:   action == "deny",
			})
			if err != nil {
				return err
			}
			chosen, err := resolvePolicyLayer(cmd.Context(), layer, action, norm)
			if err != nil {
				return err
			}
			if once && chosen.kind != "session" {
				return &client.UserError{
					Msg:  "--once applies only to a running session",
					Hint: fmt.Sprintf("%s policy %s %s --in my-vps/auth-fix --once", brand.Name, action, norm),
					Code: "flags_conflict",
					Kind: client.KindUsage,
				}
			}
			if chosen.kind == "session" {
				return runSessionPolicyRule(cmd, chosen.name, action, door, norm, once, dryRun, asJSON)
			}
			return runConfigPolicyRule(cmd, chosen, action, door, norm, dryRun, asJSON)
		},
	}
	addIn(cmd, &layer.in, "apply to this running session")
	cmd.Flags().StringVar(&layer.repo, "repo", "", "save in [repos.\"<name>\"] in config.toml (use . for this repository)")
	addProfile(cmd, &layer.profile, "save in [profiles.<name>] in config.toml")
	addAll(cmd, &layer.all, "save in [network] in config.toml for all sessions")
	if action == "allow" {
		cmd.Flags().BoolVar(&once, "once", false, "allow one connection only (or every flow currently waiting on a held request)")
	}
	cmd.Flags().BoolVar(&idn, "idn", false, "confirm an internationalised domain name")
	addDryRun(cmd, &dryRun, "show what would change without writing or sending it")
	addJSON(cmd, &asJSON)
	return cmd
}

func runSessionPolicyRule(cmd *cobra.Command, addr, action, door, target string, once, dryRun, asJSON bool) error {
	if dryRun {
		rule := api.PolicyRule{
			ID:     api.PolicyRuleID("session", "", action, door, target, ""),
			Action: action,
			Door:   door,
			Target: target,
			Layer:  "session",
		}
		if once {
			rule.Once = 1
		}
		if asJSON {
			return printJSON(map[string]any{"v": 1, "dry_run": true, "rule": rule})
		}
		say(cmd, "Would %s %s (%s) in %s.\n", action, shown(target), rule.ID, shown(addr))
		return nil
	}
	return withSession(cmd, addr, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		res, err := conn.PolicyAdd(ctx, api.PolicyAddArgs{
			ID:     s.ID,
			Action: action,
			Door:   door,
			Target: target,
			Once:   once,
		})
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		scope := "for this session"
		if once {
			scope = "once"
		}
		verb := "Allowed"
		if action == "deny" {
			verb = "Denied"
		}
		say(cmd, "%s %s (%s) on %s/%s %s.\n", verb, shown(res.Rule.Target), res.Rule.ID, shown(h.Name), shown(nameOf(*s)), scope)
		return nil
	})
}

func runConfigPolicyRule(cmd *cobra.Command, chosen resolvedLayer, action, door, target string, dryRun, asJSON bool) error {
	if dryRun {
		rule := api.PolicyRule{
			ID:     api.PolicyRuleID(chosen.kind, chosen.name, action, door, target, ""),
			Action: action,
			Door:   door,
			Target: target,
			Layer:  chosen.label(),
		}
		if asJSON {
			return printJSON(map[string]any{"v": 1, "dry_run": true, "rule": rule})
		}
		say(cmd, "Would %s %s (%s) in %s.\n", action, shown(target), rule.ID, shown(chosen.label()))
		return nil
	}
	ruleID, _, err := client.AddConfigPolicyRule(cmd.Context(), chosen.kind, chosen.name, action, target)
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
	if asJSON {
		return printJSON(map[string]any{"v": 1, "rule": rule})
	}
	verb := "Allowed"
	if action == "deny" {
		verb = "Denied"
	}
	say(cmd, "%s %s (%s) in %s (config.toml).\n", verb, shown(target), ruleID, shown(chosen.label()))
	return nil
}

func policyRmCmd() *cobra.Command {
	var layer policyLayerOpts
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rm <rule>",
		Short: "Remove a rule from one policy layer",
		Example: "  " + brand.Name + " policy rm api.example.com --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy rm api.stripe.com --repo github.com/acme/api\n" +
			"  " + brand.Name + " policy rm paste.example.net --all",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			chosen, err := resolvePolicyLayer(cmd.Context(), layer, "rm", args[0])
			if err != nil {
				return err
			}
			if chosen.kind == "session" {
				return withSession(cmd, chosen.name, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
					snap, err := conn.PolicyRemove(ctx, s.ID, args[0])
					if err != nil {
						return err
					}
					if asJSON {
						return printJSON(snap)
					}
					say(cmd, "Removed %s from %s/%s.\n", shown(args[0]), shown(h.Name), shown(nameOf(*s)))
					return nil
				})
			}
			removed, err := client.RemoveConfigPolicyRule(cmd.Context(), chosen.kind, chosen.name, args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(map[string]any{"v": 1, "removed": removed, "layer": chosen.label()})
			}
			say(cmd, "Removed %s from %s (config.toml).\n", shown(removed), shown(chosen.label()))
			return nil
		},
	}
	addIn(cmd, &layer.in, "remove from this running session")
	cmd.Flags().StringVar(&layer.repo, "repo", "", "remove from [repos.\"<name>\"] in config.toml (use . for this repository)")
	addProfile(cmd, &layer.profile, "remove from [profiles.<name>] in config.toml")
	addAll(cmd, &layer.all, "remove from [network] in config.toml")
	addJSON(cmd, &asJSON)
	return cmd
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
			if strings.TrimSpace(in) == "" {
				return &client.UserError{
					Msg:  "say which session holds this request",
					Hint: fmt.Sprintf("%s policy refuse %s --in my-vps/auth-fix", brand.Name, args[0]),
					Code: "layer_missing",
					Kind: client.KindNeedsAnswer,
				}
			}
			return withSession(cmd, in, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				snap, err := conn.PolicyRefuse(ctx, s.ID, args[0])
				if err != nil {
					return err
				}
				if asJSON {
					return printJSON(snap)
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

func localPolicySnapshot(ctx context.Context, repo, profile string) (api.PolicySnapshot, error) {
	s := client.LoadSettings()
	if repo == "." {
		origin, err := client.RepoOrigin(ctx, ".")
		if err != nil {
			return api.PolicySnapshot{}, err
		}
		repo = origin
	}
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     1,
		Preset:       s.Sandbox.Preset,
		Unknown:      s.Network.Unknown,
		Profile:      s.Sandbox.Profile,
		Repo:         repo,
		Hold:         s.Network.Hold,
		AskOpen:      s.Network.AskOpen,
		RefusalLimit: api.HoldRefusalLimit,
	}
	var rules []api.PolicyRule
	rules = appendPolicyRuleList(rules, "all", "", "deny", s.Network.Deny)
	rules = appendPolicyRuleList(rules, "all", "", "allow", s.Network.Allow)
	if rl, ok := s.Repos[repo]; repo != "" && ok {
		applyLocalPolicyLayer(&snap, rl, true)
		rules = appendPolicyRuleList(rules, "repo", repo, "deny", rl.Network.Deny)
		rules = appendPolicyRuleList(rules, "repo", repo, "allow", rl.Network.Allow)
	}
	if profile != "" {
		snap.Profile = profile
	}
	if pl, ok := s.Profiles[snap.Profile]; snap.Profile != "" && ok {
		applyLocalPolicyLayer(&snap, pl, false)
		rules = appendPolicyRuleList(rules, "profile", snap.Profile, "deny", pl.Network.Deny)
		rules = appendPolicyRuleList(rules, "profile", snap.Profile, "allow", pl.Network.Allow)
	}
	slices.SortStableFunc(rules, func(a, b api.PolicyRule) int {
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

func appendPolicyRuleList(rules []api.PolicyRule, layerKind, layerName, action string, list []string) []api.PolicyRule {
	layer := layerKind
	if layerName != "" {
		layer = layerKind + ":" + layerName
	}
	for _, target := range list {
		rules = append(rules, api.PolicyRule{
			ID:        api.PolicyRuleID(layerKind, layerName, action, api.DefaultPolicyDoor, target, ""),
			Action:    action,
			Door:      api.DefaultPolicyDoor,
			Target:    target,
			Layer:     layer,
			Removable: true,
		})
	}
	return rules
}

func applyLocalPolicyLayer(snap *api.PolicySnapshot, layer client.PolicyLayer, withProfile bool) {
	if layer.Sandbox.Preset != "" {
		snap.Preset = layer.Sandbox.Preset
	}
	if withProfile && layer.Sandbox.Profile != "" {
		snap.Profile = layer.Sandbox.Profile
	}
	if layer.Network.Unknown != "" {
		snap.Unknown = layer.Network.Unknown
	}
	if layer.Network.Hold != "" {
		snap.Hold = layer.Network.Hold
	}
	if layer.Network.AskOpen != "" {
		snap.AskOpen = layer.Network.AskOpen
	}
}
