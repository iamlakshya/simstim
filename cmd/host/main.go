// Command host is the helper the client installs on each host. It keeps sessions
// alive and serves the client over the SSH channel's stdio.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
)

const usage = `%[1]s keeps agent sessions alive on this host. The client runs it over SSH.

Usage:
  %[1]s bridge              serve one client on stdin and stdout
  %[1]s ls [--json]         list sessions
  %[1]s new [--agent a] [--dir d [--mkdir]] [--name n] [--memory-max size] [--setup|--no-setup] [-- argv…]
  %[1]s stop <id> [--json]  stop a session and keep its state for resume or restore
  %[1]s rm <id>             stop a session and remove it
  %[1]s doctor [--json]     check this host
  %[1]s wall probe [--json]              probe which sandbox walls this host supports
  %[1]s wall install <gvisor|microvm>    download and verify a pinned sandbox runtime
  %[1]s keytest             print every key the terminal sends
  %[1]s restore [--all]     start again sessions a restart (or, with --all, a stop or crash) stopped
  %[1]s idle setup <30m|never>   power this VM off when idle (a user timer runs "idle check")
  %[1]s image <ls|pull|rm|agents> manage session images and the agents disk
  %[1]s prune               remove old helpers, unused images and old runtime files
  %[1]s version
`

// commands are the helper's commands. Each gets the arguments after its name.
var commands = map[string]func(args []string) error{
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
	// SFTP, exec/shell, loopback port dial and bundle pull for the client's
	// files and editors path (spec 6.10, 17.7, 21.1). Not for people.
	"sftp":          runSFTP,
	"ssh-exec":      runSSHExec,
	"dial-port":     func(args []string) error { return host.RunDialPort(args, os.Stdin, os.Stdout) },
	"proxy-connect": func(args []string) error { return guest.RunProxyConnect(args, os.Stdin, os.Stdout, os.Stderr) },
	"pull-bundle":   runPullBundle,
	// The phone path: experimental, and left out of the usage on purpose
	// until it is launched (docs/contributing/phone-path.md).
	"pick":      func([]string) error { return host.RunPick(os.Stdin, os.Stdout) },
	"version":   printVersion,
	"--version": printVersion,
	"help":      printUsage,
	"-h":        printUsage,
	"--help":    printUsage,
}

func init() {
	host.WalledPullBundle = supervisor.PullBundle
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, brand.HostBinary)
		os.Exit(2)
	}
	run, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "Error: unknown command %q\n", os.Args[1])
		os.Exit(1)
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		var pe *proto.Error
		if errors.As(err, &pe) && pe.Hint != "" {
			fmt.Fprintf(os.Stderr, "\nTry: %s\n", pe.Hint)
		}
		os.Exit(1)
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
		return fmt.Errorf("usage: %s holder <id>", brand.HostBinary)
	}
	return host.RunHolder(args[0])
}

func runSupervise(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s supervise <id>", brand.HostBinary)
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
		return fmt.Errorf("usage: %s egress <id>. Try: start egress from the session supervisor with fd 3 connected", brand.HostBinary)
	}
	return egress.Run(args[0])
}

func runSFTP(args []string) error {
	if len(args) == 2 && args[0] == "--stage" {
		return host.RunStageSFTP(args[1], os.Stdin, os.Stdout)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: %s sftp [--stage] <id>", brand.HostBinary)
	}
	return host.RunSFTP(args[0], os.Stdin, os.Stdout)
}

func runSSHExec(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s ssh-exec <id>", brand.HostBinary)
	}
	return host.RunSSHExec(args[0], os.Stdin, os.Stdout)
}

func runPullBundle(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s pull-bundle <id>", brand.HostBinary)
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
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--agent":
			i++
			a.Agent = arg(args, i)
		case "--dir":
			i++
			a.Cwd = arg(args, i)
		case "--mkdir":
			a.MakeFolder = true
		case "--name":
			i++
			a.Name = arg(args, i)
		case "--wall":
			i++
			a.Wall = arg(args, i)
		case "--setup":
			a.Setup = api.SetupRun
		case "--no-setup":
			a.Setup = api.SetupSkip
		case "--memory-max":
			i++
			n, err := api.ParseMemoryMax(arg(args, i))
			if err != nil {
				return a, host.UserError("memory_max", "--memory-max: "+err.Error(), "Pass auto, or a size of 256M or more: "+api.MemorySizes+".")
			}
			a.MemoryMax = n
		case "--":
			a.Argv = args[i+1:]
			i = len(args)
		}
	}
	return a, nil
}

func runStop(args []string) error {
	asJSON := hasFlag(args, "--json")
	var id string
	for _, a := range args {
		if a == "--json" {
			continue
		}
		if id != "" {
			return fmt.Errorf("usage: %s stop <id> [--json]", brand.HostBinary)
		}
		id = a
	}
	if id == "" {
		return fmt.Errorf("usage: %s stop <id> [--json]", brand.HostBinary)
	}
	res, err := host.Stop(api.StopArgs{ID: id})
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	if res.AlreadyStopped {
		fmt.Printf("%s (%s) is already stopped\n", res.Session.Name, res.Session.ID)
		return nil
	}
	fmt.Printf("stopped %s (%s)\n", res.Session.Name, res.Session.ID)
	return nil
}

func runRm(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s rm <id>", brand.HostBinary)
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
			mark := "✓"
			detail := "ready"
			if w.Version != "" {
				detail += " (" + w.Version + ")"
			}
			if !w.OK {
				mark = "✕"
				detail = w.Reason
			}
			fmt.Printf("    %s %-10s (%s) %s\n", mark, w.Driver, w.Level, detail)
			if !w.OK && w.Fix != "" {
				fmt.Printf("      Try: %s\n", w.Fix)
			}
		}
	}
	return nil
}

func runWall(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s wall <probe [--json] | install <gvisor|microvm>>. Try: run %s wall probe or %s wall install microvm", brand.HostBinary, brand.HostBinary, brand.HostBinary)
	}
	if args[0] == "install" {
		return runWallInstall(args[1:])
	}
	if args[0] != "probe" {
		return fmt.Errorf("usage: %s wall <probe [--json] | install <gvisor|microvm>>. Try: run %s wall probe or %s wall install microvm", brand.HostBinary, brand.HostBinary, brand.HostBinary)
	}
	probes := wall.ProbeAll(context.Background())
	if hasFlag(args[1:], "--json") {
		return printJSON(wall.ToAPIProbes(probes))
	}
	for _, p := range probes {
		mark := "✓"
		detail := "ready"
		if p.Version != "" {
			detail += " (" + p.Version + ")"
		}
		if !p.OK {
			mark = "✕"
			detail = p.Reason
		}
		fmt.Printf("  %s %-10s %-8s %s\n", mark, p.Driver, p.Level, detail)
		if !p.OK && p.Fix != "" {
			fmt.Printf("    Try: %s\n", p.Fix)
		}
	}
	return nil
}

func runWallInstall(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s wall install <gvisor|microvm>. Try: run %s wall install microvm (or gvisor)", brand.HostBinary, brand.HostBinary)
	}
	switch args[0] {
	case "gvisor":
		p, err := gvisor.EnsureRuntime(context.Background(), runtime.GOARCH)
		if err != nil {
			return err
		}
		fmt.Printf("installed gVisor %s at %s\n", gvisor.PinnedRelease, p)
		return nil
	case "microvm", chv.DriverName:
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate host helper binary: %w. Try: reinstall the host helper", err)
		}
		vtPath, vtName := "", ""
		cand := filepath.Join(filepath.Dir(exe), brand.VTBinary)
		if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
			vtPath, vtName = cand, brand.VTBinary
		}
		res, err := chv.InstallRuntime(context.Background(), chv.InstallOptions{
			Arch:      runtime.GOARCH,
			HelperBin: exe,
			ShadowVT:  vtPath,
			VTName:    vtName,
		})
		if err != nil {
			return err
		}
		toolsFS := "erofs"
		if res.Tools != nil && res.Tools.FSType != "" {
			toolsFS = res.Tools.FSType
		}
		fmt.Printf("installed microvm runtime %s (cloud-hypervisor v%s, kernel %s, tools %s) at %s\n",
			chv.RuntimeLabel, res.VMMVersion, res.KernelVersion, toolsFS, res.Dir)
		return nil
	default:
		return fmt.Errorf("unknown wall %q. Try: run %s wall install microvm (or gvisor)", args[0], brand.HostBinary)
	}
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

func arg(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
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
