// Command host is the helper the client installs on each host. It keeps sessions
// alive and serves the client over the SSH channel's stdio.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

const usage = `%[1]s keeps agent sessions alive on this host. The client runs it over SSH.

Usage:
  %[1]s bridge              serve one client on stdin and stdout
  %[1]s ls [--json]         list sessions
  %[1]s new [--agent a] [--dir d [--mkdir]] [--name n] [--memory-max size] [--setup|--no-setup] [-- argv…]
  %[1]s stop <id> [--json]  stop a session and keep its state for resume or restore
  %[1]s rm <id>             stop a session and remove it
  %[1]s doctor [--json]     check this host
  %[1]s wall probe [--json]                     probe which sandbox walls this host supports
  %[1]s wall install <gvisor|microvm|firecracker>  download and verify a pinned sandbox runtime
  %[1]s pick [session] [--detach-key key]          pick a running session and attach from any terminal or phone SSH app
  %[1]s keytest             print every key the terminal sends
  %[1]s restore [--all]     start again sessions a restart (or, with --all, a stop or crash) stopped
  %[1]s idle setup <30m|never>   power this VM off when idle (a user timer runs "idle check")
  %[1]s image <ls|pull|rm|agents> manage session images and the agents disk
  %[1]s prune               remove old helpers, unused images and old runtime files
  %[1]s version
`

// newCommands returns the helper's command table. Each handler receives the
// arguments after its command name.
func newCommands() map[string]func(args []string) error {
	return map[string]func(args []string) error{
		"bridge": func(args []string) error {
			err := host.RunBridge(host.BridgeInput(os.Stdin, args), os.Stdout)
			// The connection has ended: stop the git that its requests run,
			// with its filters, and let a stopped start remove its half-made
			// worktree, before this process exits.
			host.EndBridge()
			return err
		},
		"idle":      runIdle,
		"holder":    runHolder,
		"supervise": runSupervise,
		"wall-init": runWallInit,
		"wall-sftp": runWallSFTP,
		"ls":        runLs,
		"new":       runNew,
		"stop":      runStop,
		"rm":        runRm,
		"doctor":    runDoctor,
		"wall":      runWall,
		"hook":      runHook,
		"restore":   runRestore,
		"prune":     runPrune,
		"keytest":   func([]string) error { return host.KeyTest() },
		"image":     runImage,
		// The helper runs git in a child of its own, and the client runs
		// repo.info over SSH. Not for people, so left out of the usage.
		"git-op": func(args []string) error { return host.RunGitOp(args, os.Stdin, os.Stdout) },
		// The egress process for one walled session, attached to fd 3.
		"egress": runEgress,
		// Internal confinement trampoline for trusted-side jails (spec 5.6).
		jail.ExecSubcommand: jail.RunExec,
		// Internal jailed image converter for microvm `image save` (spec 21.3).
		"image-save-convert": runImageSaveConvert,
		// SFTP, exec/shell, loopback port dial and bundle pull for the client's
		// files and editors path (spec 6.10, 17.7, 21.1). Not for people.
		"sftp":          runSFTP,
		"ssh-exec":      runSSHExec,
		"dial-port":     func(args []string) error { return host.RunDialPort(args, os.Stdin, os.Stdout) },
		"proxy-connect": func(args []string) error { return guest.RunProxyConnect(args, os.Stdin, os.Stdout, os.Stderr) },
		"pull-bundle":   runPullBundle,
		// The phone SSH session picker (decision 0019, decision 0067 DX 4).
		"pick":      func(args []string) error { return host.RunPickArgs(args, os.Stdin, os.Stdout) },
		"version":   printVersion,
		"--version": printVersion,
		"help":      printUsage,
		"-h":        printUsage,
		"--help":    printUsage,
	}
}

func wireHostDependencies() {
	host.WalledPullBundle = supervisor.PullBundle
	host.WalledStoppedSFTP = supervisor.ServeStoppedSFTP
}

func main() {
	version.Resolve()
	wireHostDependencies()
	os.Exit(runCLI(os.Args[1:], os.Stderr))
}

func runCLI(args []string, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintf(stderr, usage, brand.HostBinary)
		return 2
	}
	run, ok := newCommands()[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "Error: unknown command %q\n\nTry: %s --help\n", args[0], brand.HostBinary)
		return 1
	}
	if err := run(args[1:]); err != nil {
		writeCLIError(stderr, err)
		return 1
	}
	return 0
}

func writeCLIError(stderr io.Writer, err error) {
	fmt.Fprintf(stderr, "Error: %v\n", err)
	var pe *proto.Error
	if errors.As(err, &pe) && pe.Hint != "" {
		fmt.Fprintf(stderr, "\nTry: %s\n", pe.Hint)
		return
	}
	if !strings.Contains(err.Error(), "Try:") {
		fmt.Fprintf(stderr, "\nTry: %s --help\n", brand.HostBinary)
	}
}

func runIdle(args []string) error {
	msg, err := host.RunIdle(args)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func runHolder(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s holder <id>", brand.HostBinary), fmt.Sprintf("start sessions with %s new", brand.HostBinary))
	}
	return host.RunHolder(args[0])
}

func runSupervise(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s supervise <id>", brand.HostBinary), fmt.Sprintf("start sessions with %s new", brand.HostBinary))
	}
	return supervisor.Run(args[0])
}

func runWallInit(args []string) error {
	return guest.RunArgs(args)
}

func runWallSFTP(args []string) error {
	workDir := ""
	if len(args) > 0 {
		workDir = args[0]
	}
	return guest.RunSFTPServer(workDir, os.Stdin, os.Stdout)
}

func runEgress(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s egress <id>", brand.HostBinary), "start egress from the session supervisor with fd 3 connected")
	}
	return egress.Run(args[0])
}

func runSFTP(args []string) error {
	if len(args) == 2 && args[0] == "--stage" {
		return host.RunStageSFTP(args[1], os.Stdin, os.Stdout)
	}
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s sftp [--stage] <id>", brand.HostBinary), fmt.Sprintf("pass a session ID from %s ls", brand.HostBinary))
	}
	return host.RunSFTP(args[0], os.Stdin, os.Stdout)
}

func runSSHExec(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s ssh-exec <id>", brand.HostBinary), fmt.Sprintf("pass a session ID from %s ls", brand.HostBinary))
	}
	return host.RunSSHExec(args[0], os.Stdin, os.Stdout)
}

func runPullBundle(args []string) error {
	if len(args) != 1 {
		return host.UserError("usage", fmt.Sprintf("usage: %s pull-bundle <id>", brand.HostBinary), fmt.Sprintf("pass a session ID from %s ls", brand.HostBinary))
	}
	return host.RunPullBundle(args[0], os.Stdin, os.Stdout)
}

func runLs(args []string) error {
	list, err := host.List()
	if err != nil {
		return err
	}
	if hasFlag(args, "--json") {
		return printJSON(list)
	}
	for _, s := range list {
		fmt.Printf("%-10s %-20s %-9s %-12s %s\n", s.ID, s.Name, s.Agent, s.State, s.Cwd)
	}
	return nil
}

func runNew(args []string) error {
	a, err := newArgs(args)
	if err != nil {
		return err
	}
	info, err := host.New(a)
	if err != nil {
		return err
	}
	return printJSON(info)
}

// newArgs reads the arguments of `new`, with the terminal from this
// process's environment.
func newArgs(args []string) (host.NewArgs, error) {
	a := host.NewArgs{Term: os.Getenv("TERM"), ColorTerm: os.Getenv("COLORTERM"),
		TermProgram: os.Getenv("TERM_PROGRAM"), TermProgramVersion: os.Getenv("TERM_PROGRAM_VERSION")}
	hint := fmt.Sprintf("run %s new [--agent a] [--dir d [--mkdir]] [--name n] [--wall level] [--memory-max size] [-- argv…]", brand.HostBinary)

	flagArgs := args
	if sep := slices.Index(args, "--"); sep >= 0 {
		flagArgs = args[:sep]
		a.Argv = args[sep+1:]
	}

	fs := flag.NewFlagSet("new", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		setupFlag   bool
		noSetupFlag bool
		memMax      string
		memMaxSet   bool
	)
	fs.StringVar(&a.Agent, "agent", "", "")
	fs.StringVar(&a.Cwd, "dir", "", "")
	fs.BoolVar(&a.MakeFolder, "mkdir", false, "")
	fs.StringVar(&a.Name, "name", "", "")
	fs.StringVar(&a.Wall, "wall", "", "")
	fs.BoolVar(&setupFlag, "setup", false, "")
	fs.BoolVar(&noSetupFlag, "no-setup", false, "")
	fs.Func("memory-max", "", func(v string) error {
		memMax = v
		memMaxSet = true
		return nil
	})
	if err := fs.Parse(flagArgs); err != nil {
		return a, host.UserError("usage", "new: "+err.Error(), hint)
	}
	if fs.NArg() > 0 {
		return a, host.UserError("usage", fmt.Sprintf("new: unexpected argument %q (pass command arguments after --)", fs.Arg(0)), hint)
	}
	if setupFlag && noSetupFlag {
		return a, host.UserError("usage", "new: --setup and --no-setup cannot be combined", hint)
	}
	if setupFlag {
		a.Setup = api.SetupRun
	} else if noSetupFlag {
		a.Setup = api.SetupSkip
	}
	if memMaxSet {
		n, err := api.ParseMemoryMax(memMax)
		if err != nil {
			return a, host.UserError("memory_max", "--memory-max: "+err.Error(), "Pass auto, or a size of 256M or more: "+api.MemorySizes+".")
		}
		a.MemoryMax = n
	}
	return a, nil
}

func runStop(args []string) error {
	hint := fmt.Sprintf("run %s stop <id> [--keep-memory] [--json]", brand.HostBinary)
	asJSON := false
	keepMemory := false
	var id string
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--keep-memory":
			keepMemory = true
		default:
			if strings.HasPrefix(a, "-") {
				return host.UserError("usage", fmt.Sprintf("unknown flag %q", a), hint)
			}
			if id != "" {
				return host.UserError("usage", fmt.Sprintf("usage: %s stop <id> [--keep-memory] [--json]", brand.HostBinary), hint)
			}
			id = a
		}
	}
	if id == "" {
		return host.UserError("usage", fmt.Sprintf("usage: %s stop <id> [--keep-memory] [--json]", brand.HostBinary), hint)
	}
	res, err := host.Stop(api.StopArgs{ID: id, KeepMemory: keepMemory})
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	switch {
	case res.AlreadyStopped && res.MemoryKept:
		fmt.Printf("%s (%s) is already stopped with memory kept\n", res.Session.Name, res.Session.ID)
	case res.AlreadyStopped:
		fmt.Printf("%s (%s) is already stopped\n", res.Session.Name, res.Session.ID)
	case res.MemoryKept:
		fmt.Printf("stopped %s (%s) with memory kept\n", res.Session.Name, res.Session.ID)
	case res.MemoryDiscarded:
		fmt.Printf("discarded saved memory for %s (%s)\n", res.Session.Name, res.Session.ID)
	default:
		fmt.Printf("stopped %s (%s)\n", res.Session.Name, res.Session.ID)
	}
	return nil
}

func runRm(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return host.UserError("usage", fmt.Sprintf("usage: %s rm <id>", brand.HostBinary), fmt.Sprintf("pass a session ID from %s ls", brand.HostBinary))
	}
	res, err := host.Delete(args[0])
	if err != nil {
		return err
	}
	if res.Worktree != "" {
		fmt.Println(res.Worktree)
		if res.WorktreeHint != "" {
			fmt.Printf("\nTry: %s\n", res.WorktreeHint)
		}
	}
	return nil
}

func formatWallProbeStatus(ok bool, version, reason string) (mark, detail string) {
	if !ok {
		return "✕", reason
	}
	detail = "ready"
	if version != "" {
		detail += " (" + version + ")"
	}
	return "✓", detail
}

func runDoctor(args []string) error {
	d := host.Doctor()
	if hasFlag(args, "--json") {
		return printJSON(d)
	}
	fmt.Printf("%s %s on %s (%s, %s/%s)\n", brand.HostBinary, d.Version, d.Hostname, d.Distro, d.OS, d.Arch)
	for _, c := range d.Checks {
		mark := "✓"
		if !c.OK {
			mark = "✕"
		}
		fmt.Printf("  %s %-22s %s\n", mark, c.Name, c.Detail)
		if !c.OK && c.Fix != "" {
			fmt.Printf("    Try: %s\n", c.Fix)
		}
	}
	found := make([]string, 0, len(d.Agents))
	for k := range d.Agents {
		if v := d.AgentVersions[k]; v != "" {
			k += " " + v
		}
		found = append(found, k)
	}
	sort.Strings(found)
	fmt.Printf("  agents: %s\n", strings.Join(found, ", "))
	if len(d.Walls) > 0 {
		fmt.Println("  sandboxes:")
		for _, w := range d.Walls {
			mark, detail := formatWallProbeStatus(w.OK, w.Version, w.Reason)
			fmt.Printf("    %s %-10s (%s) %s\n", mark, w.Driver, w.Level, detail)
			if !w.OK && w.Fix != "" {
				fmt.Printf("      Try: %s\n", w.Fix)
			}
		}
	}
	return nil
}

func runWall(args []string) error {
	usageErr := host.UserError("usage",
		fmt.Sprintf("usage: %s wall <probe [--json] | install <gvisor|microvm|firecracker>>", brand.HostBinary),
		fmt.Sprintf("run %s wall probe or %s wall install microvm", brand.HostBinary, brand.HostBinary))
	if len(args) == 0 {
		return usageErr
	}
	if args[0] == "install" {
		return runWallInstall(args[1:])
	}
	if args[0] != "probe" {
		return usageErr
	}
	probes := wall.ProbeDrivers(context.Background(), host.AllWallDrivers())
	if hasFlag(args[1:], "--json") {
		return printJSON(wall.ToAPIProbes(probes))
	}
	for _, p := range probes {
		mark, detail := formatWallProbeStatus(p.OK, p.Version, p.Reason)
		fmt.Printf("  %s %-10s %-8s %s\n", mark, p.Driver, p.Level, detail)
		if !p.OK && p.Fix != "" {
			fmt.Printf("    Try: %s\n", p.Fix)
		}
	}
	return nil
}

func runHook(args []string) error {
	if len(args) >= 1 {
		host.RunHook(args[0], args[1:])
	}
	return nil
}

func runRestore(args []string) error {
	// Restore starts sessions again: not from inside a session.
	if err := host.CheckCaller(); err != nil {
		return err
	}
	res := host.Restore(hasFlag(args, "--all"))
	if hasFlag(args, "--json") {
		return printJSON(res)
	}
	for _, r := range res {
		fmt.Print(r.Text())
	}
	return nil
}

func runPrune([]string) error {
	removed, err := host.Prune()
	if err != nil {
		return err
	}
	removedImages, imgErr := host.PruneImages()
	if imgErr != nil {
		return imgErr
	}
	removedRuntime, rtErr := host.PruneRuntime()
	if rtErr != nil {
		return rtErr
	}
	fmt.Printf("removed %d old helper versions, %d unused images and %d old runtime files\n", len(removed), len(removedImages), len(removedRuntime))
	return nil
}

func printVersion([]string) error {
	fmt.Printf("%s %s (protocol %s)\n", brand.HostBinary, version.Version, version.Protocol)
	return nil
}

func printUsage([]string) error {
	fmt.Printf(usage, brand.HostBinary)
	return nil
}

func hasFlag(args []string, f string) bool {
	return slices.Contains(args, f)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	return nil
}
