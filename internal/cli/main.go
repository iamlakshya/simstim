// Package cli is the client's command tree: the launcher and every command.
// The binary's main (main.go at the repository root) calls Main, and
// cmd/docgen builds the reference docs from Root.
package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/version"
)

// Main runs the client with the process's arguments and returns its exit
// code, which comes from the kind of the error (docs/reference/exit-codes.md).
func Main() int {
	return MainWithIO(os.Args[1:], SystemIOStreams())
}

// MainWithIO runs the client with explicit arguments and I/O streams and
// returns its exit code without touching process-global os.Std* (decision 0066).
func MainWithIO(args []string, ios *IOStreams) int {
	ios = ios.normalized()
	if args == nil {
		args = []string{}
	}
	ctx, stop := listen()
	defer stop()
	client.ResetFlightRecorder()
	a := defaultApp()
	root := rootWithAppAndIO(a, ios)
	if code, handled := tryRunPlugin(ctx, root, args, ios); handled {
		return code
	}
	root.SetArgs(args)
	cmd, err := root.ExecuteContextC(withIO(withApp(withLine(ctx, args), a), ios))
	// ctx ends only at a signal.
	signalled := ctx.Err() != nil
	recent := client.FlightRecords(flightPrintLimit)
	if err != nil {
		client.DebugLog().Warn("the command failed", "err", err)
	}
	// The debug files are complete before the process ends.
	asJSON := jsonAsked(cmd, args)
	stopDebug(stderrForIO(ios.ErrOut, asJSON, "debug_incomplete"))
	return finish(ios.ErrOut, err, cmd, colourAskedIO(cmd, args, ios), signalled, asJSON, recent)
}

// stopDebug ends the client's debug run, and writes any warning on its
// writer. Tests replace it, to make it warn.
var stopDebug = client.StopDebug

// Root builds the command tree wired with the default composition root.
func Root() *cobra.Command { return rootWithAppAndIO(defaultApp(), nil) }

// RootWithIO builds the command tree wired with the default composition root
// and bound to explicit I/O streams.
func RootWithIO(ios *IOStreams) *cobra.Command {
	return rootWithAppAndIO(defaultApp(), ios.normalized())
}

func rootWithAppAndIO(a *app, ios *IOStreams) *cobra.Command {
	root := &cobra.Command{
		Use:   brand.Name,
		Short: "Run any coding agent on any host, and use it as if it ran here",
		// The reference index and the man page print Long. The root help
		// says the same in its usage line, and leaves Long out.
		Long:          rootLong,
		Example:       rootExample(),
		Version:       fmt.Sprintf("%s (protocol %s)", version.Version, version.Protocol),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          unknownCommand,
		RunE:          runRoot,
	}
	root.AddCommand(setupCmd(), hostCmd(), runCmd(), newCmd(), lsCmd(), showCmd(), agentsCmd(), imageCmd(), policyCmd(), secretCmd(), attachCmd(), shellCmd(), openCmd(), execCmd(), forkCmd(), rewindCmd(), resumeCmd(), stopCmd(), flipCmd(), sendCmd(), waitCmd(), rmCmd(), killCmd(), renameCmd(), portsCmd(), forwardCmd(), pullCmd(), cpCmd(), pruneCmd(), eventsCmd(), logsCmd(), doctorCmd(), debugCmd(), configCmd(), apiCmd(), mcpCmd(), sshConfigCmd(), sshProxyCmd(), mutagenSSHCmd(), mutagenSCPCmd(), demoCmd(), upgradeCmd(), versionCmd())
	root.AddCommand(topics()...)
	// Define --version without a short form so Cobra's InitDefaultVersionFlag
	// never adds -v (cli-spec 10.1). -v stays as a hidden old form.
	root.Flags().Bool("version", false, "version for "+brand.Name)
	if oldVersionShort != nil {
		var oldVersion bool
		addOldShortBoolFlag(root, "old-version", "v", &oldVersion, oldVersionShort)
	}
	addRootFlags(root)
	addDebugFlags(root)
	// Cobra adds these two itself when it runs, after guard would have
	// looked: add them now, so that they get the same errors and help.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	teach(root)
	wireCompletions(root)
	for _, c := range root.Commands() {
		if c.Name() == "help" {
			c.Args = helpArgs
			wrapHelpCmd(c)
		}
	}
	guard(root)
	attachApp(root, a)
	attachIO(root, ios)
	return root
}

func runRoot(cmd *cobra.Command, _ []string) error {
	if boolFlag(cmd, "old-version") {
		warnOld(cmd, oldVersionShort)
		return outPrintf(cmd, "%s version %s\n", cmd.Name(), cmd.Version)
	}
	return runHome(cmd)
}

func versionCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "version",
		Short:   "Print the version",
		Example: "  " + brand.Name + " version\n  " + brand.Name + " version --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := context.Background()
			if cmd != nil && cmd.Context() != nil {
				ctx = cmd.Context()
			}
			helperVer := storeOf(cmd).HelperVersionContext(ctx)
			if asJSON {
				return printJSONCmd(cmd, schema.VersionResult{
					V:        schema.Version,
					Helper:   helperVer,
					Protocol: version.Protocol,
					Version:  version.Version,
				})
			}
			return outPrintf(cmd, "%s %s (protocol %s, host helper %s)\n", brand.Name, version.Version, version.Protocol, helperVer)
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}
