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
)

func policyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Read and change sandbox policy at any layer",
		Long:  policyLongText(),
		Example: "  " + brand.Name + " policy ls --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy allow api.example.com --in my-vps/auth-fix --for 1h\n" +
			"  " + brand.Name + " policy allow api.example.com --repo .\n" +
			"  " + brand.Name + " policy check api.stripe.com --host my-vps --profile untrusted\n" +
			"  " + brand.Name + " policy log --in my-vps/auth-fix",
	}
	cmd.AddCommand(policyLsCmd(), policyAllowCmd(), policyDenyCmd(), policyRmCmd(), policyCheckCmd(), policyLogCmd(), policyRefuseCmd(), policyApplyCmd(), policyLockdownCmd(), policyLearnCmd(), policyEditCmd())
	return cmd
}

type policyLayerOpts struct {
	in      string
	host    string
	repo    string
	profile string
	all     bool
}

type resolvedLayer struct {
	kind string // "session", "host", "repo", "profile", "all"
	name string
}

func (l resolvedLayer) label() string {
	if l.name == "" {
		return l.kind
	}
	return l.kind + ":" + l.name
}

func (l resolvedLayer) flagHint() string {
	switch l.kind {
	case "session":
		return "--in " + client.ShellWord(l.name)
	case "host":
		return "--host " + client.ShellWord(l.name)
	case "repo":
		return "--repo " + client.ShellWord(l.name)
	case "profile":
		return "--profile " + client.ShellWord(l.name)
	default:
		return "--all"
	}
}

func resolvePolicyRepoFlag(ctx context.Context, raw string) (string, error) {
	r := strings.TrimSpace(raw)
	if r == "" {
		return "", nil
	}
	if r == "." {
		return client.RepoOrigin(ctx, ".")
	}
	return api.NormalizeRepoOrigin(r), nil
}

func checkPolicyInspectFlags(in, hostName, repo, profile string, all bool) error {
	if strings.TrimSpace(in) == "" {
		return nil
	}
	if strings.TrimSpace(hostName) != "" || strings.TrimSpace(repo) != "" || strings.TrimSpace(profile) != "" || all {
		return &client.UserError{
			Msg:  "--in cannot be combined with --host, --repo, --profile or --all",
			Hint: "Use --in <host>/<session> for a live session, or offline layer flags without --in.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func resolvePolicyLayer(ctx context.Context, o policyLayerOpts, action, door, target string) (resolvedLayer, error) {
	var picked []resolvedLayer
	if strings.TrimSpace(o.in) != "" {
		picked = append(picked, resolvedLayer{kind: "session", name: strings.TrimSpace(o.in)})
	}
	if strings.TrimSpace(o.host) != "" {
		picked = append(picked, resolvedLayer{kind: "host", name: strings.TrimSpace(o.host)})
	}
	if strings.TrimSpace(o.repo) != "" {
		repo, err := resolvePolicyRepoFlag(ctx, o.repo)
		if err != nil {
			return resolvedLayer{}, err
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
		doorPrefix := ""
		if door != "" && door != api.DefaultPolicyDoor {
			doorPrefix = door + " "
		}
		return resolvedLayer{}, &client.UserError{
			Msg:  "say where the rule goes: a session, a profile, a repository, a host or all sessions",
			Hint: fmt.Sprintf("%s policy %s %s%s --in my-vps/auth-fix", brand.Name, action, doorPrefix, client.ShellWord(exampleTarget)),
			Code: "layer_missing",
			Kind: client.KindNeedsAnswer,
		}
	}
	if len(picked) > 1 {
		return resolvedLayer{}, &client.UserError{
			Msg:  "pick one policy layer: --in, --host, --repo, --profile or --all",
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
	if !grant.CheckDoor(door) {
		return "", "", &client.UserError{
			Msg:  fmt.Sprintf("unsupported policy door %q", args[0]),
			Hint: "Use one of: " + strings.Join(api.ValidDoors(), ", ") + ", or leave out the door for net.",
			Code: "bad_door",
			Kind: client.KindUsage,
		}
	}
	return door, args[1], nil
}

func policyLsCmd() *cobra.Command {
	var in, hostName, repo, profile string
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "Show the merged policy and each value's layer",
		Example: "  " + brand.Name + " policy ls --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy ls --in my-vps/auth-fix --json\n" +
			"  " + brand.Name + " policy ls --host my-vps --repo . --profile untrusted",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkPolicyInspectFlags(in, hostName, repo, profile, all); err != nil {
				return err
			}
			if _, err := storeOf(cmd).LoadSettingsRawStrict(); err != nil {
				return err
			}
			if strings.TrimSpace(in) != "" {
				return withSession(cmd, in, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
					if err := drainPolicyOnContact(ctx, h, conn); err != nil {
						return err
					}
					snap, err := conn.PolicyList(ctx, s.ID)
					if err != nil {
						return err
					}
					if asJSON {
						return printJSONCmd(cmd, mapPolicySnapshot(snap))
					}
					printPolicySnapshot(ioOf(cmd).Out, snap)
					return nil
				})
			}
			snap, err := localPolicyMergedSnapshot(cmd, hostName, repo, profile)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, mapPolicySnapshot(snap))
			}
			printPolicySnapshot(ioOf(cmd).Out, snap)
			return nil
		},
	}
	addIn(cmd, &in, "show the live policy and held requests of this session")
	addHostFlag(cmd, &hostName, "include a host layer from hosts.toml")
	cmd.Flags().StringVar(&repo, "repo", "", "include a [repos.\"<name>\"] layer from config.toml (use . for this repository)")
	addProfile(cmd, &profile, "include a [profiles.<name>] layer from config.toml")
	addAll(cmd, &all, "show the top-level config.toml layer")
	addJSON(cmd, &asJSON)
	return cmd
}

func policyAllowCmd() *cobra.Command {
	return policyRuleCmd("allow", "Add an allow rule at one policy layer",
		"  "+brand.Name+" policy allow api.example.com --in my-vps/auth-fix\n"+
			"  "+brand.Name+" policy allow api.example.com --in my-vps/auth-fix --for 1h\n"+
			"  "+brand.Name+" policy allow api.example.com --in my-vps/auth-fix --once\n"+
			"  "+brand.Name+" policy allow push github.com/acme/api --in my-vps/auth-fix\n"+
			"  "+brand.Name+" policy allow api.stripe.com --repo github.com/acme/api\n"+
			"  "+brand.Name+" policy allow registry.npmjs.org --all")
}

func policyDenyCmd() *cobra.Command {
	return policyRuleCmd("deny", "Add a deny rule at one policy layer",
		"  "+brand.Name+" policy deny paste.example.net --in my-vps/auth-fix\n"+
			"  "+brand.Name+" policy deny paste.example.net --all")
}

type policyRuleOpts struct {
	layer  policyLayerOpts
	once   bool
	public bool
	idn    bool
	dryRun bool
	asJSON bool
	tools  []string
	forDur time.Duration
}

func policyRuleCmd(action, short, example string) *cobra.Command {
	var opts policyRuleOpts
	cmd := &cobra.Command{
		Use:     action + " [<door>] <target>",
		Short:   short,
		Example: example,
		Args:    cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return execPolicyRule(cmd, args, action, opts)
		},
	}
	addIn(cmd, &opts.layer.in, "apply to this running session")
	addHostFlag(cmd, &opts.layer.host, "save in [host.network] in hosts.toml")
	cmd.Flags().StringVar(&opts.layer.repo, "repo", "", "save in [repos.\"<name>\"] in config.toml (use . for this repository)")
	addProfile(cmd, &opts.layer.profile, "save in [profiles.<name>] in config.toml")
	addAll(cmd, &opts.layer.all, "save in [network] in config.toml for all sessions")
	if action == "allow" {
		cmd.Flags().BoolVar(&opts.once, "once", false, "allow one connection only (or every flow currently waiting on a held request)")
		addFor(cmd, &opts.forDur, 0, "allow for this duration, such as 1h or 15m (requires --in)")
		cmd.Flags().BoolVar(&opts.public, "public", false, "confirm pushing to a public or unverifiable repository (push door)")
		cmd.Flags().StringSliceVar(&opts.tools, "tools", nil, "open named model API tools for this host (web_fetch, web_search, code_execution, mcp, url_content, files)")
	}
	cmd.Flags().BoolVar(&opts.idn, "idn", false, "confirm an internationalised domain name")
	addDryRun(cmd, &opts.dryRun, "show what would change without writing or sending it")
	addJSON(cmd, &opts.asJSON)
	return cmd
}

func execPolicyRule(cmd *cobra.Command, args []string, action string, opts policyRuleOpts) error {
	door, rawTarget, err := parseDoorAndTarget(args)
	if err != nil {
		return err
	}
	cleanTools, err := parseModelToolFlags(opts.tools)
	if err != nil {
		return err
	}
	hasFor := cmd.Flags().Changed("for") || opts.forDur != 0
	if err := checkPolicyFlagConflicts(door, opts.once, hasFor, opts.public, len(cleanTools) > 0); err != nil {
		return err
	}
	norm, hostChk, err := normalizePolicyRuleTarget(door, rawTarget, action == "deny", opts.idn)
	if err != nil {
		return err
	}
	chosen, err := resolvePolicyLayer(cmd.Context(), opts.layer, action, door, norm)
	if err != nil {
		return err
	}
	if err := checkRuleLifetimeFlags(action, norm, chosen, opts.once, hasFor, opts.forDur); err != nil {
		return err
	}
	// A broken config.toml may hide a lock, so stop before writing or
	// sending rules (isolation spec 8.2 rule 4, cli-spec 13.4).
	rawSettings, err := storeOf(cmd).LoadSettingsRawStrict()
	if err != nil {
		return err
	}
	if len(cleanTools) > 0 && chosen.kind != "session" {
		return &client.UserError{
			Msg:  "--tools applies only to a running session",
			Hint: fmt.Sprintf("%s policy %s %s --tools %s --in my-vps/auth-fix", brand.Name, action, client.ShellWord(norm), strings.Join(cleanTools, ",")),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if err := checkPolicyRuleDoorForLayer(chosen, action, door, norm); err != nil {
		return err
	}
	if door == string(api.DoorPush) && action == "allow" {
		if err := verifyPushGrantOnLaptop(cmd, norm, chosen, opts.public); err != nil {
			return err
		}
	}
	if chosen.kind == "session" {
		return runSessionPolicyRule(cmd, chosen.name, action, door, norm, hostChk, opts.once, hasFor, opts.forDur, cleanTools, opts.dryRun, opts.asJSON)
	}
	if chosen.kind == "host" {
		return runHostPolicyRule(cmd, chosen, action, door, norm, opts.idn, opts.dryRun, opts.asJSON)
	}
	return runConfigPolicyRule(cmd, rawSettings, chosen, action, door, norm, opts.dryRun, opts.asJSON)
}

func checkPolicyRuleDoorForLayer(chosen resolvedLayer, action, door, target string) error {
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	switch chosen.kind {
	case "session":
		return nil
	case "host":
		if door != api.DefaultPolicyDoor {
			return &client.UserError{
				Msg:  "file layers do not store " + door + " rules directly",
				Hint: "Use --in <host>/<session> for live door rules, or edit hosts.toml directly.",
				Code: "bad_door",
				Kind: client.KindUsage,
			}
		}
		return nil
	default:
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
		return nil
	}
}

func checkRuleLifetimeFlags(action, norm string, chosen resolvedLayer, once, hasFor bool, forDur time.Duration) error {
	if once && hasFor {
		return &client.UserError{
			Msg:  "--once and --for cannot go together",
			Hint: "Pass either --once for one flow or --for <duration> for a timed grant.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hasFor && forDur <= 0 {
		return &client.UserError{
			Msg:  fmt.Sprintf("--for %s must be positive", forDur),
			Hint: "Pass a positive duration such as --for 1h or --for 15m.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if once && chosen.kind != "session" {
		return &client.UserError{
			Msg:  "--once applies only to a running session",
			Hint: fmt.Sprintf("%s policy %s %s --in my-vps/auth-fix --once", brand.Name, action, client.ShellWord(norm)),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hasFor && chosen.kind != "session" {
		return &client.UserError{
			Msg:  "--for applies only to a session (--in <host>/<session>)",
			Hint: fmt.Sprintf("%s policy %s %s --in my-vps/auth-fix --for %s", brand.Name, action, client.ShellWord(norm), forDur),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}
