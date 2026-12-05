// Command host is the helper the client installs on each host. It keeps sessions
// alive and serves the client over the SSH channel's stdio.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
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
			defer supervisor.WaitPendingCleanups()
			err := host.RunBridgeWithOptions(host.BridgeInput(os.Stdin, args), os.Stdout, host.BridgeOptions{
				WalledStoppedSFTP: supervisor.ServeStoppedSFTPWithCancel,
			})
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

func main() {
	version.Resolve()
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
		writeCLIErrorFor(stderr, args[0], err)
		return 1
	}
	return 0
}

func writeCLIError(stderr io.Writer, err error) {
	writeCLIErrorFor(stderr, "", err)
}

func writeCLIErrorFor(stderr io.Writer, cmdName string, err error) {
	fmt.Fprintf(stderr, "Error: %v\n", err)
	var pe *proto.Error
	if errors.As(err, &pe) && pe.Hint != "" {
		fmt.Fprintf(stderr, "\nTry: %s\n", pe.Hint)
		return
	}
	if isInternalSubcommand(cmdName) {
		return
	}
	if !strings.Contains(err.Error(), "Try:") {
		fmt.Fprintf(stderr, "\nTry: %s --help\n", brand.HostBinary)
	}
}

func isInternalSubcommand(name string) bool {
	switch name {
	case jail.ExecSubcommand, "holder", "supervise", "wall-init", "wall-sftp",
		"egress", "git-op", "image-save-convert", "sftp", "ssh-exec",
		"dial-port", "proxy-connect", "pull-bundle":
		return true
	default:
		return false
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
	defer supervisor.WaitPendingCleanups()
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
	defer supervisor.WaitPendingCleanups()
	return host.RunPullBundle(args[0], os.Stdin, os.Stdout, supervisor.PullBundle)
}

func runHook(args []string) error {
	if len(args) >= 1 {
		host.RunHook(args[0], args[1:])
	}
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

func parseFlagsOnly(name string, args []string, hint string, allowed ...string) (map[string]bool, error) {
	seen := make(map[string]bool, len(allowed))
	for _, a := range args {
		if slices.Contains(allowed, a) {
			seen[a] = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			return nil, host.UserError("usage", fmt.Sprintf("%s: unknown flag %q", name, a), hint)
		}
		return nil, host.UserError("usage", fmt.Sprintf("%s: unexpected argument %q", name, a), hint)
	}
	return seen, nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	return nil
}
