package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

type localMacOpts struct {
	local        bool
	cpus         int
	memory       string
	disk         string
	autostart    string
	idleStop     string
	imagesMode   string
	rootStepMode string
	noSandbox    bool
}

// Test hooks for `host add --local`.
var (
	checkLocalMac    = lima.CheckMacHost
	localMacSizing   = lima.MacResources
	ensurePinnedLima = lima.EnsurePinned
	localMacProvider func() provider.Provider
)

func resolveLocalMacProvider(cmd *cobra.Command) provider.Provider {
	if localMacProvider != nil {
		return localMacProvider()
	}
	for _, p := range providersOf(cmd) {
		if p != nil && p.Name() == (lima.Provider{}).Name() {
			return p
		}
	}
	return lima.Provider{}
}

func addLocalMacHost(cmd *cobra.Command, args []string, opts localMacOpts, labels map[string]string, floor string, trusted, yes bool) error {
	ctx := cmd.Context()
	asJSON := jsonOn(cmd)
	w := ioOf(cmd).ErrOut
	if asJSON {
		w = io.Discard
	}
	req, err := buildLocalMacRequest(cmd, args, opts, trusted, w)
	if err != nil {
		return err
	}
	p := resolveLocalMacProvider(cmd)
	if err := onboard.CheckCreateOn(storeOf(cmd), p, req); err != nil {
		return err
	}
	if err := lima.CheckSocketPath(provider.MachineName(req.Name)); err != nil {
		return err
	}
	unlock, err := storeOf(cmd).LockHost(ctx, req.Name, "host add")
	if err != nil {
		return err
	}
	defer unlock()
	fmt.Fprintf(w, "Setting up this Mac as %s (Lima %s, %d CPUs, %s memory, %s disk)…\n",
		req.Name, lima.PinnedVersion, req.CPUs, formatGiBText(req.Memory), formatGiBText(req.Disk))
	start := time.Now()
	if _, err := ensurePinnedLima(ctx, w); err != nil {
		return err
	}
	h, err := onboard.Create(ctx, p, req)
	if err != nil {
		return err
	}
	if len(labels) > 0 {
		h.Labels = labels
	}
	h.WallFloor = floor
	fmt.Fprintf(w, "  ✓ created %s %s in %s\n\n", h.Machine.Provider, h.Machine.ID, time.Since(start).Round(time.Second))
	// Setting up this Mac's VM counts as consent to install the helper inside it.
	var addOut hostAddOutcome
	if err := addHostWithOptions(ctx, prompts(cmd), h, hostAddOpts{
		requestedFloor: floor,
		imagesMode:     opts.imagesMode,
		rootStepMode:   opts.rootStepMode,
		noSandbox:      opts.noSandbox,
		installYes:     true,
		skipAgents:     yes,
		lockHeld:       true,
		asJSON:         asJSON,
		outcome:        &addOut,
	}); err != nil {
		r := describe(err, cmd)
		if isCancel(err) || errors.Is(err, context.Canceled) || ctx.Err() != nil || r.kind == client.KindCancelled {
			return err
		}
		fallbackHint := brand.Name + " host doctor " + client.ShellQuote(h.Name) + ", or " + brand.Name + " host rm " + client.ShellQuote(h.Name) + " --destroy"
		if r.kind == client.KindRefused || r.kind == client.KindNeedsAnswer {
			hint := r.try
			if hint == "" {
				hint = fallbackHint
			}
			return &client.UserError{
				Msg:  fmt.Sprintf("%s was created, but setting it up failed: %s", h.Name, r.msg),
				Hint: hint,
				Code: r.code,
				Kind: r.kind,
			}
		}
		return &client.UserError{
			Msg:  fmt.Sprintf("%s was created, but setting it up failed: %v", h.Name, err),
			Hint: fallbackHint,
			Code: "setup_failed",
		}
	}
	idleOut := applyCreatedIdleWithProvider(ctx, cmd, p, w, addOut.host, asJSON)
	if asJSON {
		return printJSONCmd(cmd, mapHostAddResult(addOut, true, idleOut))
	}
	fmt.Fprintf(w, "Added this Mac as %s in %s.\n", h.Name, time.Since(start).Round(time.Second))
	return nil
}

func buildLocalMacRequest(cmd *cobra.Command, args []string, opts localMacOpts, trusted bool, w io.Writer) (provider.Request, error) {
	if len(args) > 1 {
		return provider.Request{}, &client.UserError{
			Msg:  "`host add --local` takes at most one name and no SSH target",
			Hint: brand.Name + " host add --local [<name>]",
			Code: "bad_args",
			Kind: client.KindUsage,
		}
	}
	ctx := cmd.Context()
	if err := checkLocalMac(ctx); err != nil {
		return provider.Request{}, err
	}
	if !lima.ValidAutostart(opts.autostart) {
		return provider.Request{}, &client.UserError{
			Msg:  fmt.Sprintf("%q is not an autostart mode", opts.autostart),
			Hint: "Use --autostart boot, login or off.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	name := lima.DefaultMacName
	if len(args) == 1 {
		name = args[0]
	}
	cpusFlag, hasCPUs, err := parseCPUsFlag(cmd, opts.cpus)
	if err != nil {
		return provider.Request{}, err
	}
	cpus, memGiB, sizeErr := localMacSizing(ctx)
	if sizeErr != nil && (!hasCPUs || !cmd.Flags().Changed("memory")) {
		fmt.Fprintf(w, "  ! could not read this Mac's hardware (%v); using default %d CPUs and %dG memory.\n", sizeErr, cpus, memGiB)
	}
	if hasCPUs {
		cpus = cpusFlag
	}
	mem := int64(memGiB) << 30
	if cmd.Flags().Changed("memory") {
		parsed, err := parseLegacyGiBSizeFlag(cmd, "--memory", opts.memory, oldCreateMemoryBare)
		if err != nil {
			return provider.Request{}, err
		}
		if parsed > 0 {
			mem = parsed
		}
	}
	disk := int64(lima.DefaultDiskBytes)
	if cmd.Flags().Changed("disk") {
		parsed, err := parseLegacyGiBSizeFlag(cmd, "--disk", opts.disk, oldCreateDiskBare)
		if err != nil {
			return provider.Request{}, err
		}
		if parsed > 0 {
			disk = parsed
		}
	}
	autostart := opts.autostart
	if autostart == "" {
		autostart = lima.AutostartBoot
	}
	idleStop := opts.idleStop
	if idleStop == "" {
		idleStop = "never"
	}
	return provider.Request{
		Name:              name,
		CPUs:              cpus,
		Memory:            mem,
		Disk:              disk,
		IdleStop:          idleStop,
		Autostart:         autostart,
		AutostartExplicit: cmd.Flags().Changed("autostart"),
		Interactive:       inputOn(cmd),
		Trusted:           &trusted,
		Out:               w,
	}, nil
}

func applyCreatedIdle(ctx context.Context, cmd *cobra.Command, w io.Writer, h client.Host, asJSON bool) string {
	p, ok := idleProviderFor(ctx, h)
	if !ok {
		return ""
	}
	return applyCreatedIdleWithProvider(ctx, cmd, p, w, h, asJSON)
}

func applyCreatedIdleWithProvider(ctx context.Context, cmd *cobra.Command, p provider.Provider, w io.Writer, h client.Host, asJSON bool) string {
	if h.Machine == nil || !onboard.PowersOffWhenIdle(p) {
		return ""
	}
	idleOut, err := applyIdleForWithOut(ctx, w, p, h)
	if err != nil {
		if asJSON {
			note(cmd, "idle_stop_failed", "idle stop: "+err.Error())
		} else {
			fmt.Fprintf(w, "  ✕ idle stop: %v\n", err)
		}
	}
	return idleOut
}

// Keep io imported if tests inspect ensurePinnedLima signature directly.
var _ func(context.Context, io.Writer) (string, error) = ensurePinnedLima

func defaultTrueFlag(cmd *cobra.Command, name string, val bool) bool {
	if cmd.Flags().Changed(name) {
		return val
	}
	return true
}

func checkNonLocalFlags(cmd *cobra.Command) error {
	for _, f := range []string{"cpus", "memory", "disk", "autostart", "idle-stop"} {
		if cmd.Flags().Changed(f) {
			return &client.UserError{
				Msg:  "--" + f + " needs --local",
				Hint: brand.Name + " host add --local --" + f + "=…",
				Code: "bad_flag",
				Kind: client.KindUsage,
			}
		}
	}
	return nil
}
