package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

type localReadinessWaiter interface {
	WaitReady(context.Context, client.Host) (client.Host, error)
}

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
	st := storeOf(cmd)
	if _, _, err := checkLocalMacTarget(st, p, req); err != nil {
		return err
	}
	unlock, err := st.LockHost(ctx, req.Name, "host add")
	if err != nil {
		return err
	}
	defer unlock()
	existing, exists, err := checkLocalMacTarget(st, p, req)
	if err != nil {
		return err
	}
	start := time.Now()
	h, err := createOrResumeLocalMacHost(ctx, cmd, p, w, existing, exists, req, labels, floor, trusted, start)
	if err != nil {
		return err
	}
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
		return wrapLocalMacSetupErr(ctx, cmd, h.Name, exists, err)
	}
	idleOut := applyCreatedIdleWithProvider(ctx, cmd, p, w, addOut.host, asJSON)
	if asJSON {
		return printJSONCmd(cmd, mapHostAddResult(addOut, true, idleOut))
	}
	fmt.Fprintf(w, "Added this Mac as %s in %s.\n", h.Name, time.Since(start).Round(time.Second))
	return nil
}

func checkLocalMacTarget(st *client.Store, p provider.Provider, req provider.Request) (client.Host, bool, error) {
	if !client.ValidHostName(req.Name) {
		return client.Host{}, false, &client.UserError{
			Msg:  fmt.Sprintf("%q cannot name a host", req.Name),
			Hint: "Use letters, digits, dots, dashes and underscores.",
			Code: "bad_name",
			Kind: client.KindUsage,
		}
	}
	if err := client.CheckIdleStop(req.IdleStop); err != nil {
		return client.Host{}, false, err
	}
	existing, exists, err := findLocalMacHost(st, p, req.Name)
	if err != nil {
		return client.Host{}, false, err
	}
	if !exists {
		if err := lima.CheckSocketPath(provider.MachineName(req.Name)); err != nil {
			return client.Host{}, false, err
		}
	}
	return existing, exists, nil
}

func createOrResumeLocalMacHost(
	ctx context.Context,
	cmd *cobra.Command,
	p provider.Provider,
	w io.Writer,
	existing client.Host,
	exists bool,
	req provider.Request,
	labels map[string]string,
	floor string,
	trusted bool,
	start time.Time,
) (client.Host, error) {
	if exists {
		return prepareExistingLocalMacHost(ctx, cmd, p, w, existing, req, labels, floor, trusted)
	}
	fmt.Fprintf(w, "Setting up this Mac as %s (Lima %s, %d CPUs, %s memory, %s disk)…\n",
		req.Name, lima.PinnedVersion, req.CPUs, formatGiBText(req.Memory), formatGiBText(req.Disk))
	if _, err := ensurePinnedLima(ctx, w); err != nil {
		return client.Host{}, err
	}
	h, err := onboard.Create(ctx, p, req)
	if err != nil {
		return client.Host{}, err
	}
	if len(labels) > 0 {
		h.Labels = labels
	}
	h.WallFloor = floor
	fmt.Fprintf(w, "  ✓ created %s %s in %s\n\n", h.Machine.Provider, h.Machine.ID, time.Since(start).Round(time.Second))
	return h, nil
}

func wrapLocalMacSetupErr(ctx context.Context, cmd *cobra.Command, name string, resumed bool, err error) error {
	r := describe(err, cmd)
	if isCancel(err) || errors.Is(err, context.Canceled) || ctx.Err() != nil || r.kind == client.KindCancelled {
		return err
	}
	q := client.ShellQuote(name)
	fallbackHint := brand.Name + " host add " + q + " --local, or " + brand.Name + " host rm " + q + " --destroy"
	prefix := name + " was created, but setting it up failed"
	if resumed {
		prefix = "setting up " + name + " failed"
	}
	if r.kind == client.KindRefused || r.kind == client.KindNeedsAnswer {
		hint := r.try
		if hint == "" {
			hint = fallbackHint
		}
		return &client.UserError{
			Msg:  prefix + ": " + r.msg,
			Hint: hint,
			Code: r.code,
			Kind: r.kind,
		}
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("%s: %v", prefix, err),
		Hint: fallbackHint,
		Code: "setup_failed",
	}
}

func findLocalMacHost(st *client.Store, p provider.Provider, name string) (client.Host, bool, error) {
	existing, err := st.FindHost(name)
	if err != nil {
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "host_not_found" {
			return client.Host{}, false, nil
		}
		return client.Host{}, false, err
	}
	if existing.Machine == nil || existing.Machine.Provider != p.Name() {
		return client.Host{}, false, &client.UserError{
			Msg:  "there is already a host called " + name,
			Hint: brand.Name + " host add --local <another-name>",
			Code: "host_exists",
		}
	}
	return existing, true, nil
}

func prepareExistingLocalMacHost(
	ctx context.Context,
	cmd *cobra.Command,
	p provider.Provider,
	w io.Writer,
	existing client.Host,
	req provider.Request,
	labels map[string]string,
	floor string,
	trusted bool,
) (client.Host, error) {
	fmt.Fprintf(w, "Resuming setup for %s (%s %s)…\n", existing.Name, existing.Machine.Provider, existing.Machine.ID)
	if _, err := ensurePinnedLima(ctx, w); err != nil {
		return client.Host{}, err
	}
	lc, err := p.Open(existing)
	if err != nil {
		return client.Host{}, err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return client.Host{}, err
	}
	switch status {
	case client.MachineMissing:
		q := client.ShellQuote(existing.Name)
		return client.Host{}, &client.UserError{
			Msg:  fmt.Sprintf("%s is already saved, but its %s machine %s is missing", existing.Name, p.Name(), existing.Machine.ID),
			Hint: fmt.Sprintf("%s host rm %s, then run %s host add %s --local again.", brand.Name, q, brand.Name, q),
			Code: "machine_missing",
		}
	case client.MachineStopped:
		fmt.Fprintf(w, "  Starting %s…\n", existing.Machine.ID)
		if err := lc.Start(ctx); err != nil {
			return client.Host{}, err
		}
	}
	h := existing
	m := *existing.Machine
	h.Machine = &m
	if rw, ok := p.(localReadinessWaiter); ok {
		fmt.Fprintf(w, "  Waiting for %s SSH…\n", h.Machine.ID)
		h, err = rw.WaitReady(ctx, h)
		if err != nil {
			return client.Host{}, err
		}
	}
	if len(labels) > 0 {
		merged := maps.Clone(h.Labels)
		if merged == nil {
			merged = make(map[string]string, len(labels))
		}
		for k, v := range labels {
			merged[k] = v
		}
		h.Labels = merged
	}
	if floor != "" {
		h.WallFloor = floor
	}
	if cmd.Flags().Changed("trusted") {
		h.Trusted = trusted
	}
	if cmd.Flags().Changed("idle-stop") {
		h.Machine.IdleStop = req.IdleStop
	}
	return h, nil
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
