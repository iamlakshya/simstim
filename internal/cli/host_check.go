package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

// Test hooks for host doctor.
var (
	hostRouteFunc    = client.HostRoute
	runHostFixesJSON = hostFixesJSON
)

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
			h, err := storeOf(cmd).FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()
			d, conn, sessions, err := collectHostDoctor(ctx, h)
			if err != nil {
				return err
			}
			defer conn.Close()
			if asJSON && fix {
				return runHostFixesJSON(cmd.Context(), conn, h, d)
			}
			if asJSON {
				return printJSONCmd(cmd, mapHostDoctor(d, nil, false))
			}
			if err := printHostDoctorReport(ioOf(cmd), h, d); err != nil {
				return err
			}
			if err := printScrollback(ioOf(cmd).Out, sessions); err != nil {
				return err
			}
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

func collectHostDoctor(ctx context.Context, h client.Host) (client.HostInfo, *client.Conn, []client.Session, error) {
	stopSSHMaster(ctx, h)
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		return client.HostInfo{}, nil, nil, err
	}
	d, err := conn.Doctor(ctx)
	if err != nil {
		conn.Close()
		return client.HostInfo{}, nil, nil, err
	}
	if route := hostRouteFunc(ctx, h); route != "" {
		d.Route = route
	}
	appendLocalMachineChecks(ctx, h, &d)
	if d.AgentChecks, err = conn.AgentChecks(ctx); err != nil {
		conn.Close()
		return client.HostInfo{}, nil, nil, err
	}
	if perr := probeDoctorSandbox(ctx, conn, h, &d); perr != nil {
		if errors.Is(perr, context.Canceled) || stopped(ctx) {
			conn.Close()
			return client.HostInfo{}, nil, nil, perr
		}
		d.Checks = append(d.Checks, hostProbeFailCheck("sandbox-probe", "sandbox probe", h.Name, perr))
	}
	sessions, sessionsErr := appendAdvisoryDoctorChecks(ctx, conn, h, &d)
	if sessionsErr != nil && (errors.Is(sessionsErr, context.Canceled) || stopped(ctx)) {
		conn.Close()
		return client.HostInfo{}, nil, nil, sessionsErr
	}
	if rtErr := appendHostHealthReport(ctx, conn, h, &d, d.Sandbox, sessions, sessionsErr, true); rtErr != nil && (errors.Is(rtErr, context.Canceled) || stopped(ctx)) {
		conn.Close()
		return client.HostInfo{}, nil, nil, rtErr
	}
	return d, conn, sessions, nil
}

// stopSSHMaster retires any persisted SSH ControlMaster for h for new channels
// while keeping active sessions open, so the next dial opens a fresh login
// session and picks up updated group membership (such as joining kvm).
func stopSSHMaster(ctx context.Context, h client.Host) {
	if h.SSH != "" {
		client.NewSSH(ctx, h, false).StopMaster(ctx)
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

func appendAdvisoryDoctorChecks(ctx context.Context, conn *client.Conn, h client.Host, d *client.HostInfo) ([]client.Session, error) {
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
		d.Checks = append(d.Checks, hostProbeFailCheck("sessions-probe", "sessions", h.Name, err))
		return nil, err
	}
	if len(advisories) > 0 {
		if check, ok := client.AdvisoryHealthCheck(sessions, advisories); ok {
			d.Checks = append(d.Checks, check)
		}
	}
	return sessions, nil
}

func appendHostHealthReport(ctx context.Context, conn *client.Conn, h client.Host, d *client.HostInfo, probe *api.CapProbe, sessions []client.Session, sessionsErr error, recordChecks bool) error {
	var rtStatus *api.RuntimeStatusResult
	var rtErr error
	if conn != nil && conn.HasFeature("runtime") {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := conn.RuntimeStatus(rctx)
		cancel()
		if err == nil {
			rtStatus = &st
		} else {
			rtErr = err
			if recordChecks {
				d.Checks = append(d.Checks, hostProbeFailCheck("runtime-status", "runtime status", h.Name, err))
			}
		}
	}
	st := client.StoreFromContext(ctx)
	preserveCachedHealthItems(st, h.Name, d, sessionsErr != nil, rtErr != nil)
	macBatt, macSleep := client.LocalMacHostPowerHealth(ctx, h)
	d.Health = client.EvaluateHostHealth(client.HostHealthInput{
		Host:            h,
		Info:            d,
		Probe:           probe,
		RuntimeStatus:   rtStatus,
		Sessions:        sessions,
		SessionsUnknown: sessionsErr != nil,
		RuntimeUnknown:  rtErr != nil,
		Manifest:        runtimeManifestFunc(),
		MacBattery:      macBatt,
		MacSleepOn:      macSleep,
	})
	st.SaveHostHealth(h.Name, d.Drain, d.Health)
	return rtErr
}

func preserveCachedHealthItems(st *client.Store, hostName string, d *client.HostInfo, keepAdvisory, keepRuntimeMissing bool) {
	if (!keepAdvisory && !keepRuntimeMissing) || d == nil {
		return
	}
	cached, ok := st.LoadHealthCache()[hostName]
	if !ok || len(cached.Health) == 0 {
		return
	}
	have := make(map[string]bool, len(d.Health))
	for _, h := range d.Health {
		have[h.ID] = true
	}
	for _, h := range cached.Health {
		if have[h.ID] {
			continue
		}
		if (keepAdvisory && h.ID == "advisory") || (keepRuntimeMissing && h.ID == "runtime-missing") {
			d.Health = append(d.Health, h)
			have[h.ID] = true
		}
	}
}

func hostProbeFailCheck(id, name, hostName string, err error) api.Check {
	r := describe(err, nil)
	try := r.try
	if try == "" || try == debugHint {
		try = brand.Name + " host doctor " + client.ShellQuote(hostName)
	}
	return api.Check{
		ID:     id,
		Name:   name,
		OK:     false,
		Detail: r.msg,
		Fix:    try,
	}
}

func printHostDoctorReport(ios *IOStreams, h client.Host, d client.HostInfo) error {
	d = client.CleanHostInfo(d) // only the human view is cleaned
	out := &errWriter{w: ios.Out}
	fmt.Fprintf(out, "%s: %s (%s/%s), %d CPUs, %.1f GiB, %.1f GiB free disk, helper %s\n", h.Name, d.Distro, d.OS, d.Arch, d.CPUs,
		float64(d.MemTotal)/(1<<30), float64(d.DiskFree)/(1<<30), d.Version)
	if d.Route != "" {
		fmt.Fprintf(out, "route: %s\n", d.Route)
	}
	printChecks(out, ios.ErrOut, d.Checks)
	printHostHealthSection(out, ios.ErrOut, h.Name, d.Health)
	if d.Sandbox != nil {
		fmt.Fprintln(out)
		printSandboxesBlock(out, ios.ErrOut, h.Name, *d.Sandbox, h.WallFloor)
	}
	fmt.Fprintln(out, "Agents:")
	printHostAgents(out, h.Name, h.WallFloor, d.Arch, d.AgentChecks)
	return out.err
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
	applyHostFixTarget(fixes, h.SSH)
	// A cancel that comes while the host lists its fixes sends no apply:
	// no request goes after a cancel (Conn.Call).
	res, err := applyAll(fixes, func(ids []string) ([]api.Fix, error) {
		applied, aerr := conn.HostFixes(cctx, true, ids)
		applyHostFixTarget(applied, h.SSH)
		return applied, aerr
	})
	if err != nil {
		return err
	}
	return writeJSON(ioFrom(ctx).Out, mapHostDoctor(d, res, true))
}

// machineChecks run provider-specific security checks on this computer.
var machineChecks = map[string]func(context.Context, client.Host) api.Check{
	lima.Provider{}.Name(): lima.LoopbackCheck,
}
