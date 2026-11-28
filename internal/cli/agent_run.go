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

// One-command local-feel sessions (decision 0061): `<brand> <agent> [args...]`
// registers one top-level command per agent in internal/agents.Table whose
// name does not collide with an existing built-in command (skipping `shell`).

type agentRunOpts struct {
	onHost    string
	fresh     bool
	wallLevel string
	sync      bool
}

// Test hooks for `<brand> <agent>`.
var (
	agentHostGOOS = func() string { return runtime.GOOS }
	agentGetwd    = os.Getwd
	agentSetupMac func(*cobra.Command) error
)

// reservedTopCommands lists non-agent top-level commands that agent shortcuts
// must never shadow (notably `shell`, which already opens a sandbox shell).
var reservedTopCommands = map[string]bool{
	"shell": true,
}

// agentShortcutKinds returns the agent kinds from agents.Table that become
// top-level `<brand> <agent>` commands, in table order.
func agentShortcutKinds() []string {
	var kinds []string
	for _, a := range agents.Table {
		if a.Kind == "" || reservedTopCommands[a.Kind] {
			continue
		}
		kinds = append(kinds, a.Kind)
	}
	return kinds
}

// agentShortcutCmds builds one top-level command per non-colliding agent in
// agents.Table, skipping any kind that already exists on root.
func agentShortcutCmds(existing map[string]bool) []*cobra.Command {
	var cmds []*cobra.Command
	for _, a := range agents.Table {
		if a.Kind == "" || reservedTopCommands[a.Kind] || existing[a.Kind] {
			continue
		}
		cmds = append(cmds, newAgentShortcutCmd(a))
	}
	return cmds
}

func newAgentShortcutCmd(a agents.Agent) *cobra.Command {
	var o agentRunOpts
	var agentArgs []string
	var showHelp bool

	cmd := &cobra.Command{
		Use:   a.Kind + " [<arg>…]",
		Short: "Run " + a.Title + " in a session for this folder",
		Long: "Starts or re-attaches to a session for this folder on a host, runs " + a.Title + ", and\n" +
			"passes its arguments and exit code through. Running it again in the same folder\n" +
			"attaches to that session; pass --new to start another.\n\n" +
			"Flags for " + brand.Name + " go before " + a.Title + "'s own arguments (or pass -- to stop\n" +
			"flag parsing). While attached, listening TCP ports in the session are forwarded\n" +
			"to the same ports on 127.0.0.1.",
		Example: "  " + brand.Name + " " + a.Kind + "\n" +
			"  " + brand.Name + " " + a.Kind + " --on my-vps\n" +
			"  " + brand.Name + " " + a.Kind + " --new --wall process\n" +
			"  " + brand.Name + " " + a.Kind + " -p \"explain this repository\"",
		DisableFlagParsing: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			var err error
			agentArgs, showHelp, err = parseAgentPrefix(cmd, args)
			if err != nil {
				return err
			}
			if showHelp {
				return nil
			}
			if rootPre := cmd.Root().PersistentPreRunE; rootPre != nil {
				return rootPre(cmd, agentArgs)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if showHelp {
				return cmd.Help()
			}
			return runAgentShortcut(cmd, a, o, agentArgs)
		},
	}
	cmd.Flags().StringVar(&o.onHost, "on", "", "run on this saved `host` (default: default_host, sole host, or this Mac)")
	cmd.Flags().BoolVar(&o.fresh, "new", false, "start a new session for this folder instead of re-attaching")
	cmd.Flags().StringVar(&o.wallLevel, "wall", "", "sandbox wall `level`: auto, process, gvisor, microvm or none")
	cmd.Flags().BoolVar(&o.sync, "sync", false, "keep this folder in live two-way sync while attached")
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

func runAgentShortcut(cmd *cobra.Command, a agents.Agent, o agentRunOpts, agentArgs []string) error {
	wallLevel, err := parseWallFlag(o.wallLevel)
	if err != nil {
		return err
	}
	settings := client.LoadSettings()
	h, err := resolveAgentHost(cmd, a.Kind, o.onHost, settings)
	if err != nil {
		return err
	}
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return &client.UserError{
			Msg:  a.Kind + " attaches, so it needs a terminal",
			Hint: fmt.Sprintf("Run it from a terminal, or use %s new %s --agent %s --detach", brand.Name, shellWord(h.Name), a.Kind),
			Code: "no_terminal",
			Kind: client.KindUsage,
		}
	}
	cwd, err := agentGetwd()
	if err != nil {
		return fmt.Errorf("read the current folder: %w", err)
	}
	laptopDir := client.CanonicalFolder(cwd)

	// Re-attach to the remembered session for (folder, agent, host) unless
	// --new was passed or the caller supplied extra agent arguments.
	existingRec, hasExisting := client.LookupFolderSession(laptopDir, a.Kind, h.Name)
	var sess *client.Session
	if !o.fresh && len(agentArgs) == 0 && hasExisting {
		reused, err := tryReuseFolderSession(cmd, h, a, laptopDir, existingRec, wallLevel)
		if err != nil {
			return err
		}
		sess = reused
	}

	rememberOnDetach := false
	if sess == nil {
		started, err := startAgentFolderSession(cmd, h, settings, a, laptopDir, wallLevel, agentArgs)
		if err != nil {
			return err
		}
		sess = started
		if o.fresh || len(agentArgs) == 0 {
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

	return attachAgentSession(cmd, h, *sess, a, laptopDir, o.sync, rememberOnDetach)
}

// resolveAgentHost picks the target host in decision 0061's order:
// --on <host> -> default_host in config.toml -> sole saved host -> this Mac
// (offering `host add --local` on macOS).
func resolveAgentHost(cmd *cobra.Command, agentKind, onHost string, settings client.Settings) (client.Host, error) {
	if strings.TrimSpace(onHost) != "" {
		h, err := client.FindHost(onHost)
		return h, fromFlag(err, "on")
	}
	if def := strings.TrimSpace(settings.DefaultHost); def != "" {
		h, err := client.FindHost(def)
		if err != nil {
			return client.Host{}, &client.UserError{
				Msg:  fmt.Sprintf("default_host %q in config.toml is not a saved host", def),
				Hint: brand.Name + " host ls, or fix default_host in config.toml",
				Code: "host_not_found",
				Kind: client.KindNotFound,
			}
		}
		return h, nil
	}
	hosts, err := client.LoadHosts()
	if err != nil {
		return client.Host{}, err
	}
	switch len(hosts) {
	case 1:
		return hosts[0], nil
	case 0:
		if agentHostGOOS() == "darwin" {
			return offerLocalMacHost(cmd, agentKind)
		}
		return client.Host{}, &client.UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " setup, or " + brand.Name + " host add <name> <user@host>",
			Code: "no_hosts",
		}
	default:
		names := make([]string, len(hosts))
		for i, h := range hosts {
			names[i] = h.Name
		}
		first := "<host>"
		if client.ValidHostName(hosts[0].Name) {
			first = shellWord(hosts[0].Name)
		}
		return client.Host{}, &client.UserError{
			Msg:  fmt.Sprintf("%s needs a host: you have %s", agentKind, strings.Join(names, ", ")),
			Hint: fmt.Sprintf("%s %s --on %s (or set default_host in config.toml)", brand.Name, agentKind, first),
			Code: "no_default_host",
			Kind: client.KindUsage,
		}
	}
}

func offerLocalMacHost(cmd *cobra.Command, agentKind string) (client.Host, error) {
	p := prompts(cmd)
	if !p.on {
		return client.Host{}, &client.UserError{
			Msg:  "no hosts yet, and input is off to set up this Mac",
			Hint: fmt.Sprintf("%s host add --local --yes, then run %s %s", brand.Name, brand.Name, agentKind),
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

// completeAgentShortcutArgs completes leading <brand> flags (--on, --wall,
// --new, --sync) for `<brand> <agent>` commands whose DisableFlagParsing is
// true, without dialling any host.
func completeAgentShortcutArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		prev := args[len(args)-1]
		switch prev {
		case "--on":
			return completeHosts(cmd, args, toComplete)
		case "--wall":
			return completeFixed(wallItems)(cmd, args, toComplete)
		}
	}
	if val, ok := strings.CutPrefix(toComplete, "--on="); ok {
		hosts, dir := completeHosts(cmd, args, val)
		for i, h := range hosts {
			hosts[i] = "--on=" + h
		}
		return hosts, dir
	}
	if val, ok := strings.CutPrefix(toComplete, "--wall="); ok {
		items, dir := completeFixed(wallItems)(cmd, args, val)
		for i, it := range items {
			items[i] = "--wall=" + it
		}
		return items, dir
	}
	// If we are still before any agent argument, offer our own prefix flags.
	inPrefix := true
	fs := cmd.Flags()
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == "--" || w == "-" || !strings.HasPrefix(w, "-") {
			inPrefix = false
			break
		}
		if strings.HasPrefix(w, "--") {
			name, _, hasEq := strings.Cut(w[2:], "=")
			f := fs.Lookup(name)
			if f == nil {
				inPrefix = false
				break
			}
			if !hasEq && f.NoOptDefVal == "" {
				i++
			}
			continue
		}
		if w != "-h" {
			inPrefix = false
			break
		}
	}
	if inPrefix && strings.HasPrefix(toComplete, "-") {
		return completeFixed([]compItem{
			{"--on", "Run on this saved host"},
			{"--new", "Start a new session for this folder"},
			{"--wall", "Sandbox wall level"},
			{"--sync", "Keep this folder in live two-way sync while attached"},
		})(cmd, args, toComplete)
	}
	return nil, cobra.ShellCompDirectiveDefault
}
