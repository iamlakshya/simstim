package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider/lima"
	"github.com/iamlakshya/simstim/internal/schema"
)

// The host commands that check a host or report on it: test, doctor,
// restore, and the provider's start, stop and status.

// hostRouteFunc resolves a host's SSH route from `ssh -G`. Tests may replace it.
var hostRouteFunc = client.HostRoute

func hostDoctorCmd() *cobra.Command {
	var asJSON, fix, yes bool
	var format string
	cmd := &cobra.Command{
		Use:   "doctor <host>",
		Short: "Check a host's setup, and with --fix fix what it can",
		Long: "Checks the SSH route, systemd, terminfo, memory caps, swap, bubblewrap and the agents on a host.\n" +
			"It prints the SSH route from ssh -G (direct, jump via <alias>, proxy command or tailnet).\n" +
			"It checks that sessions keep running after you log out. It also checks the start-up entry\n" +
			"that brings sessions back after a reboot. It checks that bubblewrap can start a sandbox\n" +
			"and prints one sudo command when a host needs bubblewrap or Ubuntu's AppArmor profile.\n" +
			"It warns when the host has less memory than an agent's docs ask for. It warns when a\n" +
			"program in one session could drive another through its socket. For a VM made by host\n" +
			"create lima, it checks, on this computer, that the VM cannot reach services on this\n" +
			"computer's loopback address.\n\n" +
			"With --format markdown it prints one redacted Markdown block containing version, local doctor\n" +
			"and this host's doctor report, ready to paste into a bug report. Nothing is uploaded.\n\n" +
			"With --fix it offers to fix what it found: sessions that stop when you log out, the start-up\n" +
			"entry and Ghostty's terminfo. It also fixes a broken current helper link, stale session sockets\n" +
			"and old helper versions. Each fix is shown and explained before it runs. A fix that needs root,\n" +
			"such as installing bubblewrap or Ubuntu's AppArmor profile, is printed for you.",
		Example: "  " + brand.Name + " host doctor my-vps\n" +
			"  " + brand.Name + " host doctor my-vps --fix\n" +
			"  " + brand.Name + " host doctor my-vps --json\n" +
			"  " + brand.Name + " host doctor my-vps --format markdown",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateDoctorFormat(format, asJSON, fix, ""); err != nil {
				return err
			}
			if format == doctorFormatMarkdown {
				return runDoctorMarkdown(cmd, args[0])
			}
			if asJSON && fix && !yes {
				// With --json nothing is asked, so -y must answer for each fix.
				return prompts(cmd).needs(qHostFix, "a yes for each fix")
			}
			h, err := client.FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()
			d, conn, err := collectHostDoctor(ctx, h)
			if err != nil {
				return err
			}
			defer conn.Close()
			if asJSON && fix {
				return hostFixesJSON(ctx, conn, h, d)
			}
			if asJSON {
				return printJSONCmd(cmd, mapHostDoctor(d, nil, false))
			}
			printHostDoctorReport(ioOf(cmd), h, d)
			printScrollback(ctx, conn)
			if !fix {
				return nil
			}
			return fixHost(cmd, conn, h, yes)
		},
	}
	addJSON(cmd, &asJSON)
	addFix(cmd, &fix, "offer to fix the problems found, one by one")
	addYes(cmd, &yes, "with --fix, apply every fix without asking")
	cmd.Flags().StringVar(&format, "format", doctorFormatText, "output format: text or markdown (redacted block ready to paste into a bug report)")
	return cmd
}

func collectHostDoctor(ctx context.Context, h client.Host) (client.HostInfo, *client.Conn, error) {
	stopSSHMaster(ctx, h)
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		return client.HostInfo{}, nil, err
	}
	d, err := conn.Doctor(ctx)
	if err != nil {
		conn.Close()
		return client.HostInfo{}, nil, err
	}
	if route := hostRouteFunc(ctx, h); route != "" {
		d.Route = route
	}
	appendLocalMachineChecks(ctx, h, &d)
	if d.AgentChecks, err = conn.AgentChecks(ctx); err != nil {
		conn.Close()
		return client.HostInfo{}, nil, err
	}
	if perr := probeDoctorSandbox(ctx, conn, h, &d); perr != nil {
		if errors.Is(perr, context.Canceled) || stopped(ctx) {
			conn.Close()
			return client.HostInfo{}, nil, perr
		}
		d.Checks = append(d.Checks, sandboxProbeFailCheck(h.Name, perr))
	}
	sessions := appendAdvisoryDoctorChecks(ctx, conn, h, &d)
	appendHostHealthReport(ctx, conn, h, &d, sessions)
	return d, conn, nil
}

// stopSSHMaster retires any persisted SSH ControlMaster for h for new channels
// while keeping active sessions open, so the next dial opens a fresh login
// session and picks up updated group membership (such as joining kvm).
func stopSSHMaster(ctx context.Context, h client.Host) {
	if h.SSH != "" {
		(&client.SSH{Host: h}).StopMaster(ctx)
	}
}

func appendLocalMachineChecks(ctx context.Context, h client.Host, d *client.HostInfo) {
	if h.Machine == nil {
		return
	}
	if check := machineChecks[h.Machine.Provider]; check != nil {
		d.Checks = append(d.Checks, check(ctx, h))
	}
	if h.Machine.Provider == (lima.Provider{}).Name() {
		if ac, ok := lima.AutostartCheck(ctx, h); ok {
			d.Checks = append(d.Checks, ac)
		}
	}
}

func probeDoctorSandbox(ctx context.Context, conn *client.Conn, _ client.Host, d *client.HostInfo) error {
	if !conn.HasFeature("sandbox") {
		return nil
	}
	p, err := conn.CapProbe(ctx, "")
	if err != nil {
		return err
	}
	d.Sandbox = &p
	d.Walls = p.Walls
	return nil
}

func appendAdvisoryDoctorChecks(ctx context.Context, conn *client.Conn, h client.Host, d *client.HostInfo) []client.Session {
	rm := runtimeManifestFunc()
	if pinChecks := client.RuntimePinChecksFromManifest(rm, time.Now()); len(pinChecks) > 0 {
		filtered := make([]api.Check, 0, len(d.Checks)+len(pinChecks))
		for _, c := range d.Checks {
			if c.Name != "runtime pin" {
				filtered = append(filtered, c)
			}
		}
		filtered = append(filtered, pinChecks...)
		d.Checks = filtered
	}
	advisories := client.AdvisoriesFromManifest(rm)
	if len(advisories) > 0 {
		if check, ok := client.ProbedWallAdvisoryCheck(h.Name, d.Walls, advisories); ok {
			d.Checks = append(d.Checks, check)
		}
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sessions, err := conn.Sessions(sctx)
	if err != nil {
		return nil
	}
	if len(advisories) > 0 {
		if check, ok := client.AdvisoryHealthCheck(sessions, advisories); ok {
			d.Checks = append(d.Checks, check)
		}
	}
	return sessions
}

func appendHostHealthReport(ctx context.Context, conn *client.Conn, h client.Host, d *client.HostInfo, sessions []client.Session) {
	var rtStatus *api.RuntimeStatusResult
	if conn != nil && conn.HasFeature("runtime") {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if st, err := conn.RuntimeStatus(rctx); err == nil {
			rtStatus = &st
		}
		cancel()
	}
	macBatt, macSleep := client.LocalMacHostPowerHealth(ctx, h)
	d.Health = client.EvaluateHostHealth(client.HostHealthInput{
		Host:          h,
		Info:          d,
		Probe:         d.Sandbox,
		RuntimeStatus: rtStatus,
		Sessions:      sessions,
		Manifest:      runtimeManifestFunc(),
		MacBattery:    macBatt,
		MacSleepOn:    macSleep,
	})
	client.SaveHostHealth(h.Name, d.Drain, d.Health)
}

func sandboxProbeFailCheck(hostName string, err error) api.Check {
	r := describe(err, nil)
	try := r.try
	if try == "" || try == debugHint {
		try = brand.Name + " host doctor " + client.ShellQuote(hostName)
	}
	return api.Check{
		ID:     "sandbox-probe",
		Name:   "sandbox probe",
		OK:     false,
		Detail: r.msg,
		Fix:    try,
	}
}

func printHostDoctorReport(ios *IOStreams, h client.Host, d client.HostInfo) {
	d = client.CleanHostInfo(d) // only the human view is cleaned
	fmt.Fprintf(ios.Out, "%s: %s (%s/%s), %d CPUs, %.1f GiB, %.1f GiB free disk, helper %s\n", h.Name, d.Distro, d.OS, d.Arch, d.CPUs,
		float64(d.MemTotal)/(1<<30), float64(d.DiskFree)/(1<<30), d.Version)
	if d.Route != "" {
		fmt.Fprintf(ios.Out, "route: %s\n", d.Route)
	}
	printChecks(ios.Out, ios.ErrOut, d.Checks)
	printHostHealthSection(ios.Out, ios.ErrOut, h.Name, d.Health)
	if d.Sandbox != nil {
		fmt.Fprintln(ios.Out)
		printSandboxesBlock(ios.Out, ios.ErrOut, h.Name, *d.Sandbox, h.WallFloor)
	}
	fmt.Fprintln(ios.Out, "Agents:")
	printHostAgents(ios.Out, h.Name, h.WallFloor, d.Arch, d.AgentChecks)
}

// hostFixesJSON applies every fix of h, as host doctor --fix -y --json
// does, and prints the doctor's report with the fixes as they ended.
func hostFixesJSON(ctx context.Context, conn *client.Conn, h client.Host, d client.HostInfo) error {
	if stopped(ctx) {
		return errInterrupted
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	fixes, err := conn.HostFixes(cctx, false, nil)
	if err != nil {
		return err
	}
	// A cancel that comes while the host lists its fixes sends no apply:
	// no request goes after a cancel (Conn.Call).
	res, err := applyAll(fixes, func(ids []string) ([]api.Fix, error) {
		return conn.HostFixes(cctx, true, ids)
	})
	if err != nil {
		return err
	}
	for i := range res {
		// A command to run by hand names the host as the user reaches it.
		res[i].Command = strings.ReplaceAll(res[i].Command, "<host>", h.SSH)
	}
	return writeJSON(ioFrom(ctx).Out, mapHostDoctor(d, res, true))
}

func hostRestoreCmd() *cobra.Command {
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:     "restore <host>",
		Short:   "Start again the sessions that a host restart stopped",
		Long:    "Starts again the sessions that a host restart stopped. The host also does this when it starts.",
		Example: "  " + brand.Name + " host restore my-vps\n  " + brand.Name + " host restore my-vps --all --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := client.FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()
			conn, err := client.Dial(ctx, h, true)
			if err != nil {
				return err
			}
			defer conn.Close()
			res, err := conn.Restore(ctx, all)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, schema.HostRestoreResult{
					V:       schema.Version,
					Host:    h.Name,
					Results: mapRestoreItems(res),
				})
			}
			if len(res) == 0 {
				say(cmd, "Nothing to restore on %s.\n", h.Name)
			}
			printRestore(ioOf(cmd).Out, res)
			return nil
		},
	}
	addAll(cmd, &all, "also restart sessions that crashed without a host restart")
	addJSON(cmd, &asJSON)
	return cmd
}

func hostProviderCmd(action, short, long string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     action + " <host>",
		Short:   short,
		Long:    long,
		Example: "  " + brand.Name + " host " + action + " my-vps\n  " + brand.Name + " host " + action + " my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := client.FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()
			if asJSON {
				switch action {
				case "start":
					return hostStartJSON(ctx, h)
				case "stop":
					return hostStopJSON(ctx, h)
				default:
					return hostStatusJSON(ctx, h)
				}
			}
			if h.Machine != nil {
				return machineAction(ctx, h, action)
			}
			out, err := client.RunProvider(ctx, h, action)
			if err != nil {
				return err
			}
			if s := strings.TrimSpace(string(out)); s != "" {
				outPrintf(cmd, "%s\n", s)
			} else {
				say(cmd, "%s: %s done.\n", h.Name, action)
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func hostStartJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		if err := machineActionQuiet(ctx, h, "start"); err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStartResult{
			V:        schema.Version,
			Host:     h.Name,
			Action:   "start",
			State:    client.MachineRunning,
			Provider: h.Machine.Provider,
			ID:       h.Machine.ID,
		})
	}
	out, err := client.RunProvider(ctx, h, "start")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStartResult{
		V:      schema.Version,
		Host:   h.Name,
		Action: "start",
		Output: strings.TrimSpace(string(out)),
	})
}

func hostStopJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		if err := machineActionQuiet(ctx, h, "stop"); err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStopResult{
			V:        schema.Version,
			Host:     h.Name,
			Action:   "stop",
			State:    client.MachineStopped,
			Provider: h.Machine.Provider,
			ID:       h.Machine.ID,
		})
	}
	out, err := client.RunProvider(ctx, h, "stop")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStopResult{
		V:      schema.Version,
		Host:   h.Name,
		Action: "stop",
		Output: strings.TrimSpace(string(out)),
	})
}

// hostStatusJSON prints whether h runs, for scripts: the state of a machine
// that `host create` made, or what the provider script printed.
func hostStatusJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		lc, err := client.OpenMachineContext(ctx, h)
		if err != nil {
			return err
		}
		st, err := lc.Status(ctx)
		if err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStatusResult{
			V:        schema.Version,
			Host:     h.Name,
			ID:       h.Machine.ID,
			Provider: h.Machine.Provider,
			State:    st,
		})
	}
	out, err := client.RunProvider(ctx, h, "status")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStatusResult{
		V:      schema.Version,
		Host:   h.Name,
		Output: strings.TrimSpace(string(out)),
	})
}

// machineChecks run provider-specific security checks on this computer.
var machineChecks = map[string]func(context.Context, client.Host) api.Check{
	lima.Provider{}.Name(): lima.LoopbackCheck,
}
