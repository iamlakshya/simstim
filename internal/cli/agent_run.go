package cli

import (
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
	all := agents.All()
	kinds := make([]string, 0, len(all))
	for _, a := range all {
		if a.Kind != "" {
			kinds = append(kinds, a.Kind)
		}
	}
	return kinds
}

func runCmd() *cobra.Command {
	var o agentRunOpts
	var prefix, rest []string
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
			prefix, rest, showHelp, err = parseAgentPrefixSplit(cmd, args)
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
					Msg:  fmt.Sprintf("run has no flag %s, and the agent's own flags go after its name", client.CleanLine(rest[0])),
					Hint: misplacedRunFlagHint(cmd, o, prefix, rest),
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
	_, rest, showHelp, err := parseAgentPrefixSplit(cmd, raw)
	return rest, showHelp, err
}

func parseAgentPrefixSplit(cmd *cobra.Command, raw []string) (prefix, agentArgs []string, showHelp bool, err error) {
	cmd.InitDefaultHelpFlag()
	fs := cmd.Flags()
	prefix, rest, err := splitAgentPrefixArgs(cmd, fs, raw)
	if err != nil {
		return nil, nil, false, err
	}
	if len(prefix) > 0 {
		if err := fs.Parse(prefix); err != nil {
			return nil, nil, false, flagError(cmd, err)
		}
	}
	if h, _ := fs.GetBool("help"); h {
		return prefix, nil, true, nil
	}
	return prefix, rest, false, nil
}

type runPrefixScan struct {
	prefix      []string
	rest        []string
	pendingFlag string // non-empty when raw ends with a value-taking flag awaiting its value
	stoppedAt   bool   // true when scanning hit "--", a non-flag word (the agent), or an unknown flag
}

func scanAgentPrefix(fs *pflag.FlagSet, raw []string) runPrefixScan {
	var res runPrefixScan
	for i := 0; i < len(raw); i++ {
		w := raw[i]
		if w == "--" {
			res.rest = raw[i+1:]
			res.stoppedAt = true
			return res
		}
		if w == "-" || !strings.HasPrefix(w, "-") {
			res.rest = raw[i:]
			res.stoppedAt = true
			return res
		}
		if strings.HasPrefix(w, "--") {
			name, _, hasEq := strings.Cut(w[2:], "=")
			f := fs.Lookup(name)
			if f == nil {
				res.rest = raw[i:]
				res.stoppedAt = true
				return res
			}
			if hasEq || f.NoOptDefVal != "" {
				res.prefix = append(res.prefix, w)
				continue
			}
			if i+1 >= len(raw) {
				res.pendingFlag = f.Name
				return res
			}
			res.prefix = append(res.prefix, w, raw[i+1])
			i++
			continue
		}
		// Short flags: only -h belongs to <brand>; any other short flag (such
		// as -p or -c) belongs to the agent and starts agentArgs verbatim.
		if w == "-h" {
			res.prefix = append(res.prefix, w)
			continue
		}
		res.rest = raw[i:]
		res.stoppedAt = true
		return res
	}
	return res
}

func splitAgentPrefixArgs(cmd *cobra.Command, fs *pflag.FlagSet, raw []string) (prefix, rest []string, err error) {
	scan := scanAgentPrefix(fs, raw)
	if scan.pendingFlag != "" {
		unparsed(cmd)
		return nil, nil, &client.UserError{
			Msg:  "--" + scan.pendingFlag + " needs a value",
			Hint: helpOf(cmd),
			Code: "flag_value",
			Kind: client.KindUsage,
		}
	}
	return scan.prefix, scan.rest, nil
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
	// A broken config.toml may hide a lock or policy restriction, so fail
	// closed before resolving hosts, rules or session startup (same as `new`).
	settings, rawSettings, err := loadStrictSettingsPair(storeOf(cmd))
	if err != nil {
		return err
	}
	rawPull := o.pullMode
	if strings.TrimSpace(rawPull) == "" {
		rawPull = settings.Sessions.Pull
	}
	pullMode, err := client.CheckPullMode(rawPull)
	if err != nil {
		return fromFlag(err, "pull")
	}
	res, err := resolveAgentTargetResWithSettings(cmd, a.Kind, o.host, &rawSettings)
	if err != nil {
		return err
	}
	h, isAuto := res.Host, res.Auto
	if !ioOf(cmd).IsTerminal() {
		target := h.Name
		if isAuto || target == "" {
			target = client.HostAuto
		}
		return &client.UserError{
			Msg:  "run attaches, so it needs a terminal",
			Hint: fmt.Sprintf("Run it from a terminal, or use %s new %s --agent %s --detach.", brand.Name, shellWord(target), a.Kind),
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
	h, sess, reused, hasExisting, err := resolveOrReuseAgentSession(cmd, a, o, settings, rawSettings, h, res.Candidates, isAuto, laptopDir, wallLevel, setupMode, agentArgs)
	if err != nil {
		return err
	}

	rememberOnDetach := false
	if !reused {
		if sess == nil {
			chosen, started, err := startAgentFolderCandidates(cmd, res, settings, rawSettings, a, laptopDir, wallLevel, setupMode, o.continueConv, agentArgs)
			if err != nil {
				return err
			}
			h, sess = chosen, started
		}
		if o.fresh || o.continueConv || len(agentArgs) == 0 {
			rememberFolderSessionOrWarn(cmd, client.FolderSession{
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
	settings, rawSettings client.Settings,
	h client.Host,
	candidates []client.Host,
	isAuto bool,
	laptopDir, wallLevel, setupMode string,
	agentArgs []string,
) (target client.Host, sess *client.Session, reused, hasExisting bool, err error) {
	var existingRec client.FolderSession
	var hosts []client.Host
	target = h
	st := storeOf(cmd)
	switch {
	case isAuto:
		hosts, err = st.LoadHosts()
		if err != nil {
			return client.Host{}, nil, false, false, err
		}
		if !o.fresh && !o.continueConv && len(agentArgs) == 0 {
			rec, recHost, ok, lerr := st.LookupFolderSessionAnyHost(laptopDir, a.Kind, hosts)
			if lerr != nil {
				return client.Host{}, nil, false, false, lerr
			}
			if ok {
				existingRec, target, hasExisting = rec, recHost, true
			}
		}
	case len(candidates) > 1:
		rec, recHost, ok, lerr := st.LookupFolderSessionAnyHost(laptopDir, a.Kind, candidates)
		if lerr != nil {
			return client.Host{}, nil, false, false, lerr
		}
		if ok {
			existingRec, target, hasExisting = rec, recHost, true
		}
	default:
		var lerr error
		existingRec, hasExisting, lerr = st.LookupFolderSession(laptopDir, a.Kind, target.Name)
		if lerr != nil {
			return client.Host{}, nil, false, false, lerr
		}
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
		chosen, started, perr := startAgentAutoSessionOpts(cmd, a, settings, rawSettings, hosts, laptopDir, wallLevel, setupMode, o.continueConv, agentArgs)
		if perr != nil {
			return client.Host{}, nil, false, hasExisting, perr
		}
		return chosen, started, false, hasExisting, nil
	}
	return target, nil, false, hasExisting, nil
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
	ok, err := p.yesNo(cmd.Context(), "No hosts yet. Set up this Mac as a local host now?", true)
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
	return storeOf(cmd).FindHost(lima.DefaultMacName)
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
	cmd.InitDefaultHelpFlag()
	scan := scanAgentPrefix(cmd.Flags(), args)
	if scan.stoppedAt {
		return nil, cobra.ShellCompDirectiveDefault
	}
	if scan.pendingFlag != "" {
		if fn := runFlagValueCompleter(scan.pendingFlag); fn != nil {
			return fn(cmd, args, toComplete)
		}
		return nil, cobra.ShellCompDirectiveDefault
	}
	for _, f := range []struct {
		prefix string
		name   string
	}{{"--host=", "host"}, {"--wall=", "wall"}, {"--pull=", "pull"}} {
		if val, ok := strings.CutPrefix(toComplete, f.prefix); ok {
			items, dir := runFlagValueCompleter(f.name)(cmd, args, val)
			for i, it := range items {
				items[i] = f.prefix + it
			}
			return items, dir
		}
	}
	if strings.HasPrefix(toComplete, "-") {
		// Cobra visits local and inherited flags on DisableFlagParsing commands
		// before appending ValidArgsFunction results; returning no items here
		// avoids emitting every local flag twice.
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeAgents(cmd, args, toComplete)
}

func runFlagValueCompleter(name string) cobra.CompletionFunc {
	switch name {
	case "host":
		return completeHostsWithAuto
	case "wall":
		return completeFixed(wallItems)
	case "pull":
		return completeFixed(pullModeItems)
	default:
		return nil
	}
}
