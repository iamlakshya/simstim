package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/provider/docker"
	"github.com/iamlakshya/simstim/internal/provider/e2b"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

// builtinProviders returns the built-in machine providers wired by the
// composition root without init() registration (decision 0066).
func builtinProviders() []provider.Provider {
	return []provider.Provider{lima.Provider{}, docker.Provider{}, e2b.Provider{}}
}

// providers holds the active provider list for the default composition root.
// Tests swap it to inject fake providers without mutating global client state.
var providers = builtinProviders()

func currentProviders() []provider.Provider {
	return slices.Clone(providers)
}

func findProvider(name string) (provider.Provider, error) {
	return findProviderIn(defaultApp(), name)
}

func findProviderIn(a *app, name string) (provider.Provider, error) {
	p, err := a.engine.Provider(name)
	if err != nil {
		var ee *engine.Error
		if errors.As(err, &ee) {
			return nil, ee.ToUserError()
		}
		return nil, err
	}
	return p, nil
}

// powersOffWhenIdle reports whether a provider's machines stop themselves
// with the helper's idle timer (VMs), rather than with a lease kept by the
// client (sandboxes), or not at all (containers).
func powersOffWhenIdle(ctx context.Context, name string) bool {
	p, err := findProviderIn(appFromContext(ctx), name)
	return err == nil && onboard.PowersOffWhenIdle(p)
}

func idleProviderFor(ctx context.Context, h client.Host) (provider.Provider, bool) {
	if h.Machine == nil {
		return nil, false
	}
	p, err := findProviderIn(appFromContext(ctx), h.Machine.Provider)
	if err != nil || !onboard.PowersOffWhenIdle(p) {
		return nil, false
	}
	return p, true
}

func hostCreateCmd() *cobra.Command {
	var req provider.Request
	var floor, memStr, diskStr string
	var trusted, asJSON bool
	cmd := &cobra.Command{
		Use:   "create <provider> [<name>]",
		Short: "Make a host with lima, docker or e2b, and connect it",
		Long: "Make a host and set it up in one step: a local Lima VM, a Docker container (experimental),\n" +
			"or an E2B sandbox. Creating a host counts as consent to install the helper on it;\n" +
			"what is installed, and where, is printed. The name defaults to the provider's name.\n" +
			"Local Lima and Docker hosts start trusted by default (--trusted=false overrides); E2B\n" +
			"hosts start untrusted.",
		Example: "  " + brand.Name + " host create lima\n  " + brand.Name + " host create docker test --image debian:stable-slim\n  " +
			brand.Name + " host create e2b cloud --template " + e2b.DefaultTemplate,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := findProviderIn(appFrom(cmd), args[0])
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("memory") {
				if req.Memory, err = parseLegacyGiBSizeFlag(cmd, "--memory", memStr, oldCreateMemoryBare); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("disk") {
				if req.Disk, err = parseLegacyGiBSizeFlag(cmd, "--disk", diskStr, oldCreateDiskBare); err != nil {
					return err
				}
			}
			if floor != "" {
				lvl, _, err := api.ParseWallLevel(floor)
				if err != nil {
					return &client.UserError{Msg: fmt.Sprintf("--floor: %v", err), Hint: "Pass none, process, gvisor or microvm.", Code: "bad_value", Kind: client.KindUsage}
				}
				floor = lvl
			}
			req.Name = p.Name()
			if len(args) == 2 {
				req.Name = args[1]
			}
			if !lima.ValidAutostart(req.Autostart) {
				return &client.UserError{
					Msg:  fmt.Sprintf("%q is not an autostart mode", req.Autostart),
					Hint: "Use --autostart boot, login or off.",
					Code: "bad_value",
					Kind: client.KindUsage,
				}
			}
			req.AutostartExplicit = cmd.Flags().Changed("autostart")
			req.Interactive = inputOn(cmd)
			req.Out = ioOf(cmd).ErrOut
			if asJSON {
				req.Out = io.Discard
			}
			hostTrusted := onboard.DefaultTrusted(p)
			if cmd.Flags().Changed("trusted") {
				hostTrusted = trusted
			}
			return createHostWithOptions(cmd.Context(), cmd, p, req, floor, hostTrusted, asJSON)
		},
	}
	f := cmd.Flags()
	addCPUs(cmd, &req.CPUs, lima.DefaultCPUs, "lima: CPUs")
	addMemory(cmd, &memStr, fmt.Sprintf("%dG", lima.DefaultMemoryGiB), "lima: memory `size`, such as 4G")
	addDisk(cmd, &diskStr, fmt.Sprintf("%dG", lima.DefaultDiskGiB), "lima: disk `size`, such as 40G (sparse: it grows as it fills)")
	f.StringVar(&req.Image, "image", docker.DefaultImage, "docker: the image, which needs sh, bash and coreutils")
	f.StringVar(&req.Template, "template", e2b.DefaultTemplate, "e2b: the template, which sets CPUs and memory")
	addTokenCommand(cmd, &req.TokenCommand, "e2b: a command that prints the API key, if E2B_API_KEY is not set and the E2B CLI is not logged in")
	f.StringVar(&req.IdleStop, "idle-stop", "", "stop after this long with no client and no working session, or never (lima: 30m, e2b: 15m)")
	f.StringVar(&floor, "floor", "", "weakest sandbox level to pin: none, process, gvisor or microvm")
	f.StringVar(&req.Autostart, "autostart", "", "lima on macOS: start VM automatically: boot, login or off")
	f.BoolVar(&trusted, "trusted", false, "mark the host as trusted (default true for lima and docker, false for e2b; pass --trusted=false to override)")
	addJSON(cmd, &asJSON)
	return cmd
}

func createHost(ctx context.Context, p provider.Provider, req provider.Request) error {
	return createHostWithOptions(ctx, nil, p, req, "", onboard.DefaultTrusted(p), false)
}

func createHostWithOptions(ctx context.Context, cmd *cobra.Command, p provider.Provider, req provider.Request, floor string, trusted, asJSON bool) error {
	if err := onboard.CheckCreate(p, req); err != nil {
		return err
	}
	unlock, err := client.StoreFromContext(ctx).LockHost(ctx, req.Name, "host create")
	if err != nil {
		return err
	}
	defer unlock()
	w := ioFrom(ctx).ErrOut
	if asJSON {
		w = io.Discard
	}
	fmt.Fprintf(w, "Creating %s with %s…\n", req.Name, p.Name())
	start := time.Now()
	req.Trusted = &trusted
	h, err := onboard.Create(ctx, p, req)
	if err != nil {
		return err
	}
	h.WallFloor = floor
	fmt.Fprintf(w, "  ✓ created %s %s in %s\n\n", h.Machine.Provider, h.Machine.ID, time.Since(start).Round(time.Second))
	// Making the host counts as the yes to its helper, so nothing is asked.
	var addOut hostAddOutcome
	if err := addHostWithOptions(ctx, &prompter{out: w}, h, hostAddOpts{
		requestedFloor: floor,
		installYes:     true,
		skipAgents:     true,
		lockHeld:       true,
		asJSON:         asJSON,
		outcome:        &addOut,
	}); err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("%s was created, but setting it up failed: %v", h.Name, err),
			Hint: brand.Name + " host doctor " + h.Name + ", or " + brand.Name + " host rm " + h.Name + " --destroy",
			Code: "setup_failed",
		}
	}
	idleOut := applyCreatedIdle(ctx, cmd, w, addOut.host, asJSON)
	if asJSON {
		return printJSONCmd(cmd, mapHostCreateResult(addOut, idleOut, time.Since(start)))
	}
	fmt.Fprintf(w, "Created %s in %s.\n", h.Name, time.Since(start).Round(time.Second))
	return nil
}

// saveHost adds h to hosts.toml, or replaces the host of the same name,
// unless ctx has ended.
func saveHost(ctx context.Context, h client.Host) error {
	return client.StoreFromContext(ctx).SaveHost(ctx, h)
}

func applyIdleWithOut(ctx context.Context, w io.Writer, h client.Host) (string, error) {
	var p provider.Provider
	if h.Machine != nil {
		p, _ = findProviderIn(appFromContext(ctx), h.Machine.Provider)
	}
	return applyIdleForWithOut(ctx, w, p, h)
}

func applyIdleForWithOut(ctx context.Context, w io.Writer, p provider.Provider, h client.Host) (string, error) {
	out, err := onboard.SetIdleFor(ctx, p, h)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(w, "  ✓ idle stop: %s\n", client.CleanLine(out)) // the host's own words
	return out, nil
}

// machineAction runs host start, stop or status for a host that a provider
// made.
func machineAction(ctx context.Context, h client.Host, action string) error {
	return runMachineAction(ctx, h, action, true)
}

func machineActionQuiet(ctx context.Context, h client.Host, action string) error {
	return runMachineAction(ctx, h, action, false)
}

func runMachineAction(ctx context.Context, h client.Host, action string, verbose bool) error {
	ios := ioFrom(ctx)
	lc, err := client.OpenMachineContext(ctx, h)
	if err != nil {
		return err
	}
	switch action {
	case "start":
		if _, err := client.HostTransport(ctx, h, verbose); err != nil {
			return err
		}
		if verbose {
			fmt.Fprintf(ios.ErrOut, "%s is running.\n", h.Name)
		}
	case "stop":
		if err := lc.Stop(ctx); err != nil {
			return err
		}
		(&client.SSH{Host: h}).ExitMaster(ctx)
		if verbose {
			fmt.Fprintf(ios.ErrOut, "%s is stopped. Attaching to one of its sessions starts it again.\n", h.Name)
		}
	default:
		if !verbose {
			return nil
		}
		st, err := lc.Status(ctx)
		if err != nil {
			return err
		}
		b, err := json.Marshal(struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			State    string `json:"state"`
		}{
			ID:       h.Machine.ID,
			Provider: h.Machine.Provider,
			State:    st,
		})
		if err != nil {
			return fmt.Errorf("encode host status: %w", err)
		}
		if _, err := ios.Out.Write(jsonSafe(append(b, '\n'))); err != nil {
			return fmt.Errorf("write host status: %w", err)
		}
	}
	return nil
}
