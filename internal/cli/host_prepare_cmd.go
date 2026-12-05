package cli

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/engine"
)

func hostPrepareCmd() *cobra.Command {
	var floor, imagesMode, rootStepMode string
	var separateAccounts, yes bool
	cmd := &cobra.Command{
		Use:   "prepare <host>",
		Short: "Probe a host, prepare its runtime and test its sandbox wall",
		Long: "Probes a saved host's sandbox capabilities, installs or repairs the pinned\n" +
			"sandbox runtime files, offers any optional one-time root setup step, pins\n" +
			"the host's wall floor and boots a short test sandbox to verify the wall.\n\n" +
			"--floor pins a weaker sandbox floor than the strongest level found.\n" +
			"--images chooses how sandbox runtime files reach the host: auto (default),\n" +
			"host or laptop. --root-step chooses what to do with optional root setup:\n" +
			"run, print or skip. --separate-accounts requests the optional root-owned\n" +
			"slot launcher step, with one sudo line that allows no arguments (not\n" +
			"available in release builds yet while the launcher waits for an outside\n" +
			"security review).",
		Example: "  " + brand.Name + " host prepare my-vps\n" +
			"  " + brand.Name + " host prepare my-vps --root-step print\n" +
			"  " + brand.Name + " host prepare my-vps --images laptop",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			floor, imagesMode, rootStepMode, err = validateHostAddFlags(floor, imagesMode, rootStepMode, false, false, 0, false)
			if err != nil {
				return err
			}
			return runHostPrepare(cmd.Context(), ioOf(cmd).ErrOut, prompts(cmd), args[0], hostAddOpts{
				requestedFloor:   floor,
				imagesMode:       imagesMode,
				rootStepMode:     rootStepMode,
				separateAccounts: separateAccounts,
				installYes:       yes,
				skipAgents:       true,
				commandName:      "host prepare",
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&floor, "floor", "", "weakest sandbox level to pin: none, process, gvisor or microvm")
	addImages(cmd, &imagesMode, "how runtime files reach the host: auto, host or laptop")
	addRootStep(cmd, &rootStepMode, "what to do with optional root steps: run, print or skip")
	f.BoolVar(&separateAccounts, "separate-accounts", false, "include the optional root-owned slot launcher step (not available in release builds yet)")
	addYes(cmd, &yes, "prepare without interactive prompts (prints root steps unless --root-step is set)")
	return cmd
}

func runHostPrepare(ctx context.Context, w io.Writer, pr *prompter, name string, opts hostAddOpts) error {
	req := engine.AddHostRequest{
		RequestedFloor:   opts.requestedFloor,
		ImagesMode:       opts.imagesMode,
		RootStepMode:     opts.rootStepMode,
		NitroSlots:       opts.nitroSlots,
		SeparateAccounts: opts.separateAccounts,
		NoSandbox:        opts.noSandbox,
		CommandName:      opts.commandName,
		InstallYes:       opts.installYes,
		Interactive:      pr != nil && pr.on,
		InitTimeout:      hostAddInitTimeout,
		RPCTimeout:       hostAddRPCTimeout,
		RuntimeManifest:  runtimeManifestFunc,
		PrepareSandbox:   prepareSandboxBoot,
	}
	res, err := appFromContext(ctx).engine.PrepareHost(ctx, name, req, hostAddObserver(w, pr, nil, pr.changes()))
	if err != nil {
		if isCancel(err) || ctx.Err() != nil {
			return pr.cancelOf(err)
		}
		return err
	}
	printHostAddReadySummary(w, res.Host, prepareOutcomeFromEngine(res.Prepare))
	return nil
}
