package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/schema"
)

// pluginWaitDelay bounds pipe draining and graceful shutdown after a PATH
// plugin exits or its context cancels (swapped in tests).
var pluginWaitDelay = 2 * time.Second

type pluginRootFlags struct {
	noColor   bool
	noInput   bool
	hasDebug  bool
	debug     string
	debugFile string
}

// reservedRootNames returns every built-in top-level command name, alias,
// hidden legacy name, help topic and Cobra completion command so a PATH plugin
// can never shadow built-in behaviour.
func reservedRootNames(root *cobra.Command) map[string]bool {
	res := map[string]bool{
		"help":                          true,
		"completion":                    true,
		cobra.ShellCompRequestCmd:       true,
		cobra.ShellCompNoDescRequestCmd: true,
	}
	if root == nil {
		return res
	}
	for _, sub := range root.Commands() {
		if sub.Name() != "" {
			res[sub.Name()] = true
		}
		for _, a := range sub.Aliases {
			if a != "" {
				res[a] = true
			}
		}
	}
	return res
}

func discoverRootPlugins(root *cobra.Command) []client.Plugin {
	return client.DiscoverPlugins(os.Getenv("PATH"), os.Getenv("PATHEXT"), reservedRootNames(root))
}

func matchExactRootPlugin(root *cobra.Command, args []string) (client.Plugin, bool) {
	if len(args) == 0 {
		return client.Plugin{}, false
	}
	p, rest, ok := client.ResolvePlugin(args, os.Getenv("PATH"), os.Getenv("PATHEXT"), reservedRootNames(root))
	if !ok || len(rest) != 0 {
		return client.Plugin{}, false
	}
	return p, true
}

// splitLeadingRootFlags parses only recognised persistent root flags before a
// plugin subcommand. Any unknown flag, --help, --version or bare "--" hands
// control back to Cobra so standard flag errors and help stay intact.
func splitLeadingRootFlags(args []string) (pluginRootFlags, []string, bool) {
	var flags pluginRootFlags
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "" || !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if a == "--" {
			return flags, nil, false
		}
		switch {
		case a == "--no-color":
			flags.noColor = true
		case strings.HasPrefix(a, "--no-color="):
			b, err := strconv.ParseBool(strings.TrimPrefix(a, "--no-color="))
			if err != nil {
				return flags, nil, false
			}
			flags.noColor = b
		case a == "--no-input":
			flags.noInput = true
		case strings.HasPrefix(a, "--no-input="):
			b, err := strconv.ParseBool(strings.TrimPrefix(a, "--no-input="))
			if err != nil {
				return flags, nil, false
			}
			flags.noInput = b
		case a == "--debug":
			flags.hasDebug = true
			flags.debug = diag.CatList
		case strings.HasPrefix(a, "--debug="):
			flags.hasDebug = true
			flags.debug = strings.TrimPrefix(a, "--debug=")
		case a == "--debug-file":
			if i+1 >= len(args) {
				return flags, nil, false
			}
			i++
			flags.debugFile = args[i]
		case strings.HasPrefix(a, "--debug-file="):
			flags.debugFile = strings.TrimPrefix(a, "--debug-file=")
		default:
			return flags, nil, false
		}
		i++
	}
	if i >= len(args) {
		return flags, nil, false
	}
	return flags, args[i:], true
}

// tryRunPlugin checks whether args invoke a discovered <brand>-<name> plugin on
// PATH. Built-ins always win; when a plugin matches, it inherits ios and
// receives <BRAND>_BIN and <BRAND>_API_LEVEL with its remaining args verbatim.
func tryRunPlugin(ctx context.Context, root *cobra.Command, args []string, ios *IOStreams) (int, bool) {
	flags, rest, ok := splitLeadingRootFlags(args)
	if !ok || len(rest) == 0 {
		return 0, false
	}
	reserved := reservedRootNames(root)
	if reserved[rest[0]] {
		return 0, false
	}
	p, pluginArgs, matched := client.ResolvePlugin(rest, os.Getenv("PATH"), os.Getenv("PATHEXT"), reserved)
	if !matched {
		return 0, false
	}

	extraEnv := []string{
		brand.Env("API_LEVEL") + "=" + strconv.Itoa(schema.APILevel),
	}
	if bin := client.SelfBin(); bin != "" {
		extraEnv = append(extraEnv, brand.Env("BIN")+"="+bin)
	}
	if flags.noColor {
		extraEnv = append(extraEnv, "NO_COLOR=1")
	}
	if flags.noInput {
		extraEnv = append(extraEnv, noInputEnv+"=1")
	}
	if flags.hasDebug {
		if _, err := diag.ParseCats(flags.debug); err != nil {
			uerr := &client.UserError{
				Msg:  "--debug: " + err.Error(),
				Hint: "Pass --debug alone for every category, or a list in the = form, such as --debug=attach,net.",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
			code := finish(ios.ErrOut, uerr, nil, !flags.noColor && ios.ColorEnabled(), ctx.Err() != nil, false, nil)
			return code, true
		}
		extraEnv = append(extraEnv, diag.EnvCats()+"="+flags.debug)
	}
	if flags.debugFile != "" {
		extraEnv = append(extraEnv, diag.EnvFile()+"="+flags.debugFile)
	}

	//nolint:gosec // PATH plugin dispatch intentionally executes the user-installed <brand>-<name> binary found on PATH.
	cmd := exec.CommandContext(ctx, p.Path, pluginArgs...)
	cmd.Stdin = ios.In
	cmd.Stdout = ios.Out
	cmd.Stderr = ios.ErrOut
	cmd.Env = mergePluginEnv(os.Environ(), extraEnv)
	cmd.WaitDelay = pluginWaitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return cmd.Process.Kill()
		}
		return nil
	}

	err := cmd.Run()
	if err == nil || (errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil) {
		return 0, true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return pluginExitCode(ee), true
	}
	if ctx.Err() != nil {
		code := finish(ios.ErrOut, ctx.Err(), nil, !flags.noColor && ios.ColorEnabled(), true, false, nil)
		return code, true
	}
	uerr := &client.UserError{
		Msg:  fmt.Sprintf("could not run plugin %q (%s): %v", p.Name, p.Path, err),
		Hint: fmt.Sprintf("Check that %s is executable and has a valid interpreter line.", p.Path),
		Code: "plugin_exec_failed",
	}
	code := finish(ios.ErrOut, uerr, nil, !flags.noColor && ios.ColorEnabled(), false, false, nil)
	return code, true
}

func mergePluginEnv(base, extra []string) []string {
	norm := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	override := make(map[string]struct{}, len(extra))
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok {
			override[norm(k)] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, drop := override[norm(k)]; drop {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func writePluginHelp(w io.Writer, p client.Plugin) error {
	if _, err := fmt.Fprintf(w,
		"Plugin: %s %s\nExecutable: %s\n\nUsage:\n  %s %s [args...]\n\nRun \"%s %s --help\" for plugin-specific options.\n(Plugins are executables on PATH; \"help\" does not execute them.)\n",
		brand.Name, shown(p.Name), shown(p.Path),
		brand.Name, shown(p.Name),
		brand.Name, shown(p.Name),
	); err != nil {
		return fmt.Errorf("write plugin help: %w", err)
	}
	return nil
}

func wrapHelpCmd(helpCmd *cobra.Command) {
	origRun := helpCmd.Run
	origRunE := helpCmd.RunE
	helpCmd.Run = nil
	helpCmd.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 && !isBuiltInPath(cmd.Root(), args) {
			if p, ok := matchExactRootPlugin(cmd.Root(), args); ok {
				return writePluginHelp(cmd.OutOrStdout(), p)
			}
		}
		if origRunE != nil {
			return origRunE(cmd, args)
		}
		if origRun != nil {
			origRun(cmd, args)
		}
		return nil
	}
}

func isBuiltInPath(root *cobra.Command, args []string) bool {
	at := root
	for _, w := range args {
		next := subcommand(at, w)
		if next == nil {
			return false
		}
		at = next
	}
	return true
}

func appendPluginUsageSection(b *strings.Builder, root *cobra.Command) {
	plugins := discoverRootPlugins(root)
	if len(plugins) == 0 {
		return
	}
	pad := root.NamePadding()
	for _, p := range plugins {
		if len(p.Name) > pad {
			pad = len(p.Name)
		}
	}
	b.WriteString("\nPlugins:\n")
	for _, p := range plugins {
		fmt.Fprintf(b, "  %-*s %s\n", pad, p.Name, shown(p.Path))
	}
}

func rootPluginSuggestions(root *cobra.Command) []named {
	plugins := discoverRootPlugins(root)
	if len(plugins) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []named
	for _, p := range plugins {
		if !seen[p.Name] {
			seen[p.Name] = true
			aliases := []string{p.Name}
			if dash := strings.Join(p.Words, "-"); dash != p.Name {
				aliases = append(aliases, dash)
			}
			out = append(out, named{p.Name, aliases})
		}
		if len(p.Words) > 1 && !seen[p.Words[0]] {
			seen[p.Words[0]] = true
			out = append(out, named{p.Words[0], []string{p.Words[0]}})
		}
	}
	return out
}

// completeRootPlugins completes discovered PATH plugins and multi-word plugin
// subcommands without ever executing a plugin binary.
func completeRootPlugins(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	plugins := discoverRootPlugins(cmd.Root())
	if len(plugins) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	prefix := len(args)
	descByWord := map[string]string{}
	var order []string
	for _, p := range plugins {
		if len(p.Words) <= prefix {
			continue
		}
		if !slices.Equal(p.Words[:prefix], args) {
			continue
		}
		w := p.Words[prefix]
		if !strings.HasPrefix(w, toComplete) {
			continue
		}
		desc := "Plugin (" + p.Binary + ")"
		if len(p.Words) > prefix+1 {
			desc = "Plugin subcommands"
		}
		if prev, exists := descByWord[w]; !exists {
			descByWord[w] = desc
			order = append(order, w)
		} else if len(p.Words) == prefix+1 && prev == "Plugin subcommands" {
			descByWord[w] = desc
		}
	}
	if len(order) > 0 {
		items := make([]compItem, 0, len(order))
		for _, w := range order {
			items = append(items, compItem{val: w, desc: descByWord[w]})
		}
		return matchItems(items, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
	// If args already resolve to a plugin, let the shell use default file
	// completion for the plugin's own arguments.
	if prefix > 0 {
		if _, _, matched := client.MatchPlugin(args, plugins, reservedRootNames(cmd.Root())); matched {
			return nil, cobra.ShellCompDirectiveDefault
		}
	}
	return nil, cobra.ShellCompDirectiveNoFileComp
}
