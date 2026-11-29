package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

// The session verb `run <agent>` (decision 0063, which replaces the command
// of 0061): run in a laptop folder, it starts or re-attaches to that folder's
// session on a host and runs the agent there. Flags for this tool go before
// the agent's name; every word after it passes to the agent unchanged.

type agentRunOpts struct {
	host         string
	fresh        bool
	continueConv bool
	wallLevel    string
	pullMode     string
	sync         bool
	setup        bool
	noSetup      bool
}

// Test hooks for `<brand> run <agent>`.
var (
	agentHostGOOS = func() string { return runtime.GOOS }
	agentGetwd    = os.Getwd
	agentSetupMac func(*cobra.Command) error
)

// runAgentKinds returns the agent kinds that `run` takes, in table order.
func runAgentKinds() []string {
	kinds := make([]string, 0, len(agents.Table))
	for _, a := range agents.Table {
		if a.Kind != "" {
			kinds = append(kinds, a.Kind)
		}
	}
	return kinds
}

func runCmd() *cobra.Command {
	var o agentRunOpts
	var rest []string
	var showHelp bool

	cmd := &cobra.Command{
		Use:   "run [<flag>…] <agent> [<argument>…]",
		Short: "Run an agent on this folder in a session, and attach to it",
		Long: "Runs an agent in a session for this folder on a host, as if it ran here. The\n" +
			"session starts from this folder, at the same path, with the agent's settings and\n" +
			"never its credentials. Running it again in the same folder attaches to that\n" +
			"session; pass --new to start another, or --continue to copy this folder's local\n" +
			"conversation into a new session and carry on from it.\n\n" +
			"Flags for " + brand.Name + " go before the agent's name. Every word after it passes to\n" +
			"the agent unchanged, and the command exits with the agent's exit code. While\n" +
			"attached on an SSH host, listening TCP ports in the session are forwarded to\n" +
			"127.0.0.1 automatically (picking a free local port if busy, with an OSC 777\n" +
			"notification per new forward; set [sessions] forward_ports = \"off\" to disable).",
		Example: "  " + brand.Name + " run claude\n" +
			"  " + brand.Name + " run --continue claude\n" +
			"  " + brand.Name + " run --host my-vps codex\n" +
			"  " + brand.Name + " run --new --wall microvm claude\n" +
			"  " + brand.Name + " run claude -p \"explain this repository\"",
		DisableFlagParsing: true,
		// The flags go before the agent's name, so Use places them, and
		// Cobra must not add "[flags]" at the end.
		DisableFlagsInUseLine: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			var err error
			rest, showHelp, err = parseAgentPrefix(cmd, args)
			if err != nil {
				return err
			}
			if showHelp {
				return nil
			}
			if rootPre := cmd.Root().PersistentPreRunE; rootPre != nil {
				return rootPre(cmd, rest)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if showHelp {
				return cmd.Help()
			}
			if len(rest) == 0 {
				unparsed(cmd)
				return &client.UserError{
					Msg:  "run needs an agent: " + strings.Join(runAgentKinds(), ", "),
					Hint: brand.Name + " run claude",
					Code: "agent_needed",
					Kind: client.KindUsage,
				}
			}
			if strings.HasPrefix(rest[0], "-") && rest[0] != "-" {
				unparsed(cmd)
				return &client.UserError{
					Msg:  fmt.Sprintf("run has no flag %s, and the agent's own flags go after its name", rest[0]),
					Hint: brand.Name + " run claude " + strings.Join(rest, " "),
					Code: "unknown_flag",
					Kind: client.KindUsage,
				}
			}
			a, err := findAgent(rest[0], runAgentKinds())
			if err != nil {
				return err
			}
			return runAgentShortcut(cmd, a, o, rest[1:])
		},
	}
	addHostFlag(cmd, &o.host, "run on this saved `host`, - for the last session's host, or auto to pick from live room (default: "+client.DefaultHostEnv()+", host default, the only non-shared host, or this Mac)")
	cmd.Flags().BoolVar(&o.fresh, "new", false, "start a new session for this folder instead of attaching to its session")
	cmd.Flags().BoolVar(&o.continueConv, "continue", false, "copy this folder's local conversation into a new session and continue it")
	cmd.Flags().StringVar(&o.wallLevel, "wall", "", "sandbox wall `level`: auto, process, gvisor, microvm or none")
	cmd.Flags().StringVar(&o.pullMode, "pull", "", "pull changes into "+brand.Name+"/<name> on detach or exit (`mode`: ask, auto or never)")
	cmd.Flags().BoolVar(&o.sync, "sync", false, "keep this folder in live two-way sync while attached")
	cmd.Flags().BoolVar(&o.setup, "setup-script", false, "run the repository's setup script this time, whatever your answer for it")
	cmd.Flags().BoolVar(&o.noSetup, "no-setup-script", false, "do not run the repository's setup script this time")
	return cmd
}

// parseAgentPrefix splits leading flags owned by <brand> (local and inherited
// persistent flags) from the agent's own arguments, parses the prefix into
// cmd's flags, and returns the verbatim agent arguments. Any non-flag word,
// "--", or unknown flag stops prefix parsing so agent flags such as -p or
// --resume pass straight through unchanged.
func parseAgentPrefix(cmd *cobra.Command, raw []string) (agentArgs []string, showHelp bool, err error) {
	cmd.InitDefaultHelpFlag()
	fs := cmd.Flags()
	prefix, rest, err := splitAgentPrefixArgs(cmd, fs, raw)
	if err != nil {
		return nil, false, err
	}
	if len(prefix) > 0 {
		if err := fs.Parse(prefix); err != nil {
			return nil, false, flagError(cmd, err)
		}
	}
	if h, _ := fs.GetBool("help"); h {
		return nil, true, nil
	}
	return rest, false, nil
}

func splitAgentPrefixArgs(cmd *cobra.Command, fs *pflag.FlagSet, raw []string) (prefix, rest []string, err error) {
	for i := 0; i < len(raw); i++ {
		w := raw[i]
		if w == "--" {
			return prefix, raw[i+1:], nil
		}
		if w == "-" || !strings.HasPrefix(w, "-") {
			return prefix, raw[i:], nil
		}
		if strings.HasPrefix(w, "--") {
			name, _, hasEq := strings.Cut(w[2:], "=")
			f := fs.Lookup(name)
			if f == nil {
				return prefix, raw[i:], nil
			}
			if hasEq || f.NoOptDefVal != "" {
				prefix = append(prefix, w)
				continue
			}
			if i+1 >= len(raw) {
				unparsed(cmd)
				return nil, nil, &client.UserError{
					Msg:  "--" + f.Name + " needs a value",
					Hint: helpOf(cmd),
					Code: "flag_value",
					Kind: client.KindUsage,
				}
			}
			prefix = append(prefix, w, raw[i+1])
			i++
			continue
		}
		// Short flags: only -h belongs to <brand>; any other short flag (such
		// as -p or -c) belongs to the agent and starts agentArgs verbatim.
		if w == "-h" {
			prefix = append(prefix, w)
			continue
		}
		return prefix, raw[i:], nil
	}
	return prefix, nil, nil
}

// runFlagChecks checks run's own flags before any host is dialled, and
// returns the setup-script mode ("" when neither flag was passed) and the
// wall level.
func runFlagChecks(a agents.Agent, o agentRunOpts) (setupMode, wallLevel string, err error) {
	if o.setup && o.noSetup {
		return "", "", &client.UserError{
			Msg:  "--setup-script and --no-setup-script cannot go together",
			Hint: "Pass one of them.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if o.setup || o.noSetup {
		setupMode = setupValue(o.setup)
	}
	wallLevel, err = parseWallFlag(o.wallLevel)
	if err != nil {
		return "", "", err
	}
	if o.continueConv {
		if err := validateRunContinueFlags(a, wallLevel); err != nil {
			return "", "", err
		}
	}
	return setupMode, wallLevel, nil
}

func runAgentShortcut(cmd *cobra.Command, a agents.Agent, o agentRunOpts, agentArgs []string) error {
	setupMode, wallLevel, err := runFlagChecks(a, o)
	if err != nil {
		return err
	}
	settings := client.LoadSettings()
	rawPull := o.pullMode
	if strings.TrimSpace(rawPull) == "" {
		rawPull = settings.Sessions.Pull
	}
	pullMode, err := client.CheckPullMode(rawPull)
	if err != nil {
		return fromFlag(err, "pull")
	}
	h, isAuto, err := resolveAgentTarget(cmd, a.Kind, o.host)
	if err != nil {
		return err
	}
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		target := h.Name
		if isAuto || target == "" {
			target = client.HostAuto
		}
		return &client.UserError{
			Msg:  "run attaches, so it needs a terminal",
			Hint: fmt.Sprintf("Run it from a terminal, or use %s new %s --agent %s --detach", brand.Name, shellWord(target), a.Kind),
			Code: "no_terminal",
			Kind: client.KindUsage,
		}
	}
	cwd, err := agentGetwd()
	if err != nil {
		return fmt.Errorf("read the current folder: %w", err)
	}
	laptopDir := client.CanonicalFolder(cwd)
	if o.continueConv {
		if err := checkRunContinueConversations(settings, h, laptopDir, a.Kind); err != nil {
			return err
		}
	}
	h, sess, reused, hasExisting, err := resolveOrReuseAgentSession(cmd, a, o, settings, h, isAuto, laptopDir, wallLevel, setupMode, agentArgs)
	if err != nil {
		return err
	}

	rememberOnDetach := false
	if !reused {
		if sess == nil {
			started, err := startAgentFolderSession(cmd, h, settings, a, laptopDir, wallLevel, setupMode, o.continueConv, agentArgs, "", "")
			if err != nil {
				return err
			}
			sess = started
		}
		if o.fresh || o.continueConv || len(agentArgs) == 0 {
			_ = client.RememberFolderSession(client.FolderSession{
				Folder:    laptopDir,
				Agent:     a.Kind,
				Host:      h.Name,
				SessionID: sess.ID,
				Name:      sess.Name,
			})
		} else if !hasExisting {
			// One-shot invocations (such as --version or -p "...") in a new
			// folder should not leave an exited session pinned to the folder;
			// remember only if the user detaches while the session is still live.
			rememberOnDetach = true
		}
	}

	return attachAgentSession(cmd, h, *sess, a, laptopDir, pullMode, o.sync, rememberOnDetach)
}

func resolveOrReuseAgentSession(
	cmd *cobra.Command,
	a agents.Agent,
	o agentRunOpts,
	settings client.Settings,
	h client.Host,
	isAuto bool,
	laptopDir, wallLevel, setupMode string,
	agentArgs []string,
) (target client.Host, sess *client.Session, reused, hasExisting bool, err error) {
	var existingRec client.FolderSession
	var hosts []client.Host
	target = h
	if isAuto {
		hosts, err = client.LoadHosts()
		if err != nil {
			return client.Host{}, nil, false, false, err
		}
		if !o.fresh && !o.continueConv && len(agentArgs) == 0 {
			if rec, recHost, ok := client.LookupFolderSessionAnyHost(laptopDir, a.Kind, hosts); ok {
				existingRec, target, hasExisting = rec, recHost, true
			}
		}
	} else {
		existingRec, hasExisting = client.LookupFolderSession(laptopDir, a.Kind, target.Name)
	}
	if !o.fresh && !o.continueConv && len(agentArgs) == 0 && hasExisting {
		sess, err = tryReuseFolderSession(cmd, target, a, laptopDir, existingRec, wallLevel, setupMode)
		if err != nil {
			return client.Host{}, nil, false, false, err
		}
		if sess != nil {
			return target, sess, true, true, nil
		}
	}
	if isAuto {
		chosen, started, perr := startAgentAutoSessionOpts(cmd, a, settings, hosts, laptopDir, wallLevel, setupMode, o.continueConv, agentArgs)
		if perr != nil {
			return client.Host{}, nil, false, hasExisting, perr
		}
		return chosen, started, false, hasExisting, nil
	}
	return target, nil, false, hasExisting, nil
}

// resolveAgentTarget picks the target host through client.ResolveHost (decision
// 0063, isolation spec 14.10.1 and 18.2): --host, then DefaultHostEnv(), then
// hosts.toml's `default` (set by `host default`), then the sole non-shared
// host, and on macOS with no hosts yet, an offer to run `host add --local`.
func resolveAgentTarget(cmd *cobra.Command, agentKind, host string) (client.Host, bool, error) {
	trimmed := strings.TrimSpace(host)
	res, err := client.ResolveHost(client.ResolveHostOptions{
		Arg:     trimmed,
		Command: "run",
		Agent:   agentKind,
	})
	if err != nil {
		if trimmed != "" {
			return client.Host{}, false, fromFlag(err, "host")
		}
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "no_hosts" && agentHostGOOS() == "darwin" {
			h, merr := offerLocalMacHost(cmd, agentKind)
			return h, false, merr
		}
		return client.Host{}, false, err
	}
	if res.Auto {
		return client.Host{}, true, nil
	}
	return res.Host, false, nil
}

func resolveAgentHost(cmd *cobra.Command, agentKind, host string) (client.Host, error) {
	h, isAuto, err := resolveAgentTarget(cmd, agentKind, host)
	if err != nil || !isAuto {
		return h, err
	}
	hosts, err := client.LoadHosts()
	if err != nil {
		return client.Host{}, err
	}
	chosen, _, resID, err := resolveAgentAutoHost(cmd, agentKind, "", client.LoadSettings(), hosts)
	if err == nil {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		_ = client.CancelPlacement(context.WithoutCancel(ctx), resID)
	}
	return chosen, err
}

func offerLocalMacHost(cmd *cobra.Command, agentKind string) (client.Host, error) {
	p := prompts(cmd)
	if !p.on {
		return client.Host{}, &client.UserError{
			Msg:  "no hosts yet, and input is off to set up this Mac",
			Hint: fmt.Sprintf("%s host add --local --yes, then %s run %s", brand.Name, brand.Name, agentKind),
			Code: "needs_answer",
			Kind: client.KindNeedsAnswer,
		}
	}
	ok, err := p.yesNo("No hosts yet. Set up this Mac as a local host now?", true)
	if err != nil {
		return client.Host{}, err
	}
	if !ok {
		return client.Host{}, &client.UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " host add --local, or " + brand.Name + " host add <name> <user@host>",
			Code: "no_hosts",
		}
	}
	setupMac := agentSetupMac
	if setupMac == nil {
		setupMac = func(c *cobra.Command) error {
			return addLocalMacHost(c, nil, localMacOpts{}, nil, "", false, false)
		}
	}
	if err := setupMac(cmd); err != nil {
		return client.Host{}, err
	}
	return client.FindHost(lima.DefaultMacName)
}

var pullModeItems = []compItem{
	{"ask", "Prompt to pull on detach or exit (default)"},
	{"auto", "Pull into the session branch automatically"},
	{"never", "Do not offer pull on detach or exit"},
}

// completeRunArgs completes `run`, whose DisableFlagParsing is true, without
// dialling any host: this tool's flags and their values before the agent, the
// agent's name, and nothing after it (those words belong to the agent).
func completeRunArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		switch args[len(args)-1] {
		case "--host":
			return completeHostsWithAuto(cmd, args, toComplete)
		case "--wall":
			return completeFixed(wallItems)(cmd, args, toComplete)
		case "--pull":
			return completeFixed(pullModeItems)(cmd, args, toComplete)
		}
	}
	for _, f := range []struct {
		prefix string
		fn     cobra.CompletionFunc
	}{{"--host=", completeHostsWithAuto}, {"--wall=", completeFixed(wallItems)}, {"--pull=", completeFixed(pullModeItems)}} {
		if val, ok := strings.CutPrefix(toComplete, f.prefix); ok {
			items, dir := f.fn(cmd, args, val)
			for i, it := range items {
				items[i] = f.prefix + it
			}
			return items, dir
		}
	}
	if !runArgsBeforeAgent(cmd, args) {
		return nil, cobra.ShellCompDirectiveDefault
	}
	if strings.HasPrefix(toComplete, "-") {
		return completeFixed([]compItem{
			{"--host", "Run on this saved host"},
			{"--new", "Start a new session for this folder"},
			{"--continue", "Carry this folder's local conversation into a new session"},
			{"--wall", "Sandbox wall level"},
			{"--pull", "Pull changes on detach or exit (ask, auto, never)"},
			{"--sync", "Keep this folder in live two-way sync while attached"},
		})(cmd, args, toComplete)
	}
	return completeAgents(cmd, args, toComplete)
}

// runArgsBeforeAgent reports whether args hold only this tool's flags, so the
// next word is the agent's name.
func runArgsBeforeAgent(cmd *cobra.Command, args []string) bool {
	fs := cmd.Flags()
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == "--" || w == "-" || !strings.HasPrefix(w, "-") {
			return false
		}
		if strings.HasPrefix(w, "--") {
			name, _, hasEq := strings.Cut(w[2:], "=")
			f := fs.Lookup(name)
			if f == nil {
				return false
			}
			if !hasEq && f.NoOptDefVal == "" {
				i++
			}
			continue
		}
		if w != "-h" {
			return false
		}
	}
	return true
}
