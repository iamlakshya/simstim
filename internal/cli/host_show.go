package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostShowCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "show <host>",
		Short: "Show a host's settings, sandbox levels and status",
		Long: "Shows the saved settings of a host and dials it without waking it to check its\n" +
			"system, agents and sandbox drivers. A host that does not answer prints its saved\n" +
			"settings and the reason, and exits with 0.",
		Example: "  " + brand.Name + " host show my-vps\n  " + brand.Name + " host show my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := storeOf(cmd).FindHost(args[0])
			if err != nil {
				return err
			}
			state, err := fetchHostShow(cmd.Context(), h)
			if err != nil {
				return err
			}
			return renderHostShow(cmd, h, state, asJSON)
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

type hostShowState struct {
	reachable     bool
	dialErr       error
	info          *client.HostInfo
	doctorErr     error
	hasSandbox    bool
	sandbox       *api.CapProbe
	sandboxErr    error
	sessionsKnown bool
	sessionsErr   error
	runtimeErr    error
	sessionCount  int
}

func fetchHostShow(ctx context.Context, h client.Host) (hostShowState, error) {
	dctx, cancel := context.WithTimeout(client.WithoutInstall(client.WithoutWake(ctx)), 30*time.Second)
	defer cancel()

	st, err := fetchHostShowOnce(ctx, dctx, h)
	if err != nil || st.sandbox == nil || !st.sandbox.KVM.StaleGroup() || h.SSH == "" {
		return st, err
	}
	// The shared SSH ControlMaster predates a group change (for example,
	// usermod -aG kvm). Retire it for new channels and probe once more on a
	// fresh login session without interrupting active attaches.
	stopSSHMaster(dctx, h)
	fresh, ferr := fetchHostShowOnce(ctx, dctx, h)
	if ferr != nil {
		return fresh, ferr
	}
	if !fresh.reachable {
		return st, nil
	}
	return fresh, nil
}

func fetchHostShowOnce(ctx, dctx context.Context, h client.Host) (hostShowState, error) {
	var st hostShowState
	conn, err := client.Dial(dctx, h, false)
	if err != nil {
		if errors.Is(err, context.Canceled) || stopped(ctx) {
			return st, err
		}
		st.dialErr = err
		return st, nil
	}
	defer conn.Close()
	st.reachable = true
	if d, err := conn.Doctor(dctx); err == nil {
		// The launcher does not ask for agent_checks, so host show omits them too (cli-spec 11.2, rule 4).
		d.AgentChecks = nil
		st.info = &d
	} else if errors.Is(err, context.Canceled) || stopped(ctx) {
		return st, err
	} else {
		st.doctorErr = err
	}
	var sessions []client.Session
	if list, err := conn.Sessions(dctx); err == nil {
		sessions = list
		st.sessionsKnown = true
		st.sessionCount = len(list)
	} else if errors.Is(err, context.Canceled) || stopped(ctx) {
		return st, err
	} else {
		st.sessionsErr = err
	}
	st.hasSandbox = conn.HasFeature("sandbox")
	if st.hasSandbox {
		p, err := conn.CapProbe(dctx, "")
		switch {
		case err == nil:
			st.sandbox = &p
		case errors.Is(err, context.Canceled) || stopped(ctx):
			return st, err
		default:
			st.sandboxErr = err
		}
	}
	if st.info != nil {
		if rtErr := appendHostHealthReport(dctx, conn, h, st.info, st.sandbox, sessions, st.sessionsErr, false); rtErr != nil {
			if errors.Is(rtErr, context.Canceled) || stopped(ctx) {
				return st, rtErr
			}
			st.runtimeErr = rtErr
		}
	}
	return st, nil
}

func renderHostShow(cmd *cobra.Command, h client.Host, st hostShowState, asJSON bool) error {
	ios := ioOf(cmd)
	if asJSON {
		if st.doctorErr != nil {
			note(cmd, "host_info_failed", fmt.Sprintf("could not inspect %s: %s", h.Name, describe(st.doctorErr, nil).msg))
		}
		if st.sessionsErr != nil {
			note(cmd, "sessions_failed", fmt.Sprintf("could not list sessions on %s: %s", h.Name, describe(st.sessionsErr, nil).msg))
		}
		if st.runtimeErr != nil {
			note(cmd, "runtime_status_failed", fmt.Sprintf("could not inspect runtime files on %s: %s", h.Name, describe(st.runtimeErr, nil).msg))
		}
		return showHostJSON(ios.Out, h, st)
	}
	det := client.BuildHostDetails(h, st.info, st.sessionCount)
	out := &errWriter{w: ios.Out}
	printHostDetails(out, det)
	if !st.reachable {
		if outdated, ok := client.ParseHelperOutdated(st.dialErr); ok {
			fmt.Fprintf(out, "  Helper      %s %s (this client needs %s)\n", brand.HostBinary, shown(outdated.Installed), shown(outdated.Wanted))
			fmt.Fprintf(ios.ErrOut, "Try: %s host upgrade %s\n", brand.Name, client.ShellQuote(h.Name))
			return out.err
		}
		r := describe(st.dialErr, nil)
		fmt.Fprintf(out, "\n%s did not answer: %s\n", h.Name, shown(r.msg))
		fallback := brand.Name + " host doctor " + client.ShellQuote(h.Name)
		try := r.try
		if try == "" || try == debugHint {
			try = fallback
		}
		fmt.Fprintf(ios.ErrOut, "Try: %s\n", shownTry(try, fallback))
		return out.err
	}
	if st.doctorErr != nil {
		r := describe(st.doctorErr, nil)
		fmt.Fprintf(out, "\nHost info failed: %s\n", shown(r.msg))
		fallback := brand.Name + " host doctor " + client.ShellQuote(h.Name)
		try := r.try
		if try == "" || try == debugHint {
			try = fallback
		}
		fmt.Fprintf(ios.ErrOut, "Try: %s\n", shownTry(try, fallback))
	}
	if st.sessionsErr != nil {
		fmt.Fprintf(ios.ErrOut, "Warning: could not list sessions on %s: %s\n", h.Name, shown(describe(st.sessionsErr, nil).msg))
	}
	if st.runtimeErr != nil {
		fmt.Fprintf(ios.ErrOut, "Warning: could not inspect runtime files on %s: %s\n", h.Name, shown(describe(st.runtimeErr, nil).msg))
	}
	if st.info != nil {
		printHostHealthSection(out, ios.ErrOut, h.Name, st.info.Health)
	}
	printHostSandboxSection(out, ios.ErrOut, h, st.hasSandbox, st.sandbox, st.sandboxErr)
	return out.err
}

func printHostSandboxSection(rows, hints io.Writer, h client.Host, hasSandbox bool, sandbox *api.CapProbe, sandboxErr error) {
	if sandbox != nil {
		fmt.Fprintln(rows)
		printSandboxesBlock(rows, hints, h.Name, *sandbox, h.WallFloor)
		if len(sandbox.Walls) > 0 {
			fmt.Fprintf(rows, "\nWall drivers on %s:\n", h.Name)
			printWallDrivers(rows, hints, sandbox.Walls)
		}
		printMissingHostPackages(rows, hints, *sandbox)
		return
	}
	if !hasSandbox {
		fmt.Fprintf(rows, "\nSandboxes on %s:\n  ✕ the helper on %s is too old for sandboxes\n", h.Name, h.Name)
		fmt.Fprintf(hints, "    Try: %s host upgrade %s\n", brand.Name, client.ShellQuote(h.Name))
		return
	}
	r := describe(sandboxErr, nil)
	msg := shown(r.msg)
	if msg == "" {
		msg = "unknown error"
	}
	fmt.Fprintf(rows, "\nSandboxes on %s:\n  ✕ sandbox probe failed: %s\n", h.Name, msg)
	fallback := brand.Name + " host doctor " + client.ShellQuote(h.Name)
	try := r.try
	if try == "" || try == debugHint {
		try = fallback
	}
	fmt.Fprintf(hints, "    Try: %s\n", shownTry(try, fallback))
}

func printMissingHostPackages(rows, hints io.Writer, p api.CapProbe) {
	if p.OS != "linux" {
		return
	}
	nitroNeedsACL := p.Nitro != nil && p.Nitro.Present && !p.Nitro.Usable && !p.HasSetfacl
	if !p.KVM.Present && !nitroNeedsACL {
		return
	}
	var pkgs []string
	if !p.HasSetfacl && ((p.KVM.Present && !p.KVM.Usable) || nitroNeedsACL) {
		pkgs = append(pkgs, "acl")
	}
	if p.KVM.Present && !p.HasNewuidmap {
		pkgs = append(pkgs, "uidmap")
	}
	if len(pkgs) == 0 {
		return
	}
	fmt.Fprintf(rows, "\nOptional host packages missing: %s\n", strings.Join(pkgs, ", "))
	fmt.Fprintf(hints, "  Try: %s\n", pkgInstallCommand(p.Distro, pkgs...))
}

func showHostJSON(w io.Writer, h client.Host, st hostShowState) error {
	base := mapHost(h)
	obj := schema.HostShow{
		V:          schema.Version,
		Classifier: base.Classifier,
		Labels:     base.Labels,
		Lock:       base.Lock,
		Machine:    base.Machine,
		Name:       base.Name,
		Network:    base.Network,
		Place:      base.Place,
		Prepared:   base.Prepared,
		Provider:   base.Provider,
		Reachable:  st.reachable,
		Repos:      base.Repos,
		Secrets:    base.Secrets,
		SSH:        base.SSH,
		SSHConfig:  base.SSHConfig,
		Trusted:    h.Trusted,
		WallFloor:  base.WallFloor,
	}
	if !st.reachable && st.dialErr != nil {
		r := describe(st.dialErr, nil)
		obj.Error = r.msg
		try := r.try
		if try == "" || try == debugHint {
			try = brand.Name + " host doctor " + client.ShellQuote(h.Name)
		}
		obj.Try = try
	} else {
		if st.sessionsKnown {
			count := st.sessionCount
			obj.SessionCount = &count
		}
		if st.info != nil {
			cp := *st.info
			cp.AgentChecks = nil
			obj.Info = mapHostInfo(&cp)
		} else if st.doctorErr != nil {
			r := describe(st.doctorErr, nil)
			obj.Error = r.msg
			try := r.try
			if try == "" || try == debugHint {
				try = brand.Name + " host doctor " + client.ShellQuote(h.Name)
			}
			obj.Try = try
		}
		if st.sandbox != nil {
			obj.Sandbox = mapSandboxProbe(st.sandbox)
		} else if st.sandboxErr != nil {
			r := describe(st.sandboxErr, nil)
			obj.SandboxError = r.msg
		}
	}
	return writeJSON(w, obj)
}

func printHostDetails(w io.Writer, d client.HostDetails) {
	fmt.Fprintf(w, "%s\n", d.Name)
	fmt.Fprintf(w, "  Target      %s\n", d.Target)
	if d.SSHConfig != "" {
		fmt.Fprintf(w, "  SSH config  %s\n", d.SSHConfig)
	}
	trusted := "no"
	if d.Trusted {
		trusted = "yes"
	}
	fmt.Fprintf(w, "  Trusted     %s\n", trusted)
	if d.WallFloor != "" {
		fmt.Fprintf(w, "  Floor       %s\n", d.WallFloor)
	}
	if d.Machine != nil {
		fmt.Fprintf(w, "  Machine     %s (%s)\n", d.Machine.Provider, d.Machine.ID)
		if d.Machine.IdleStop != "" {
			fmt.Fprintf(w, "  Idle stop   %s\n", d.Machine.IdleStop)
		}
	}
	if len(d.Labels) > 0 {
		fmt.Fprintf(w, "  Labels      %s\n", strings.Join(d.Labels, ", "))
	}
	if len(d.Secrets) > 0 {
		fmt.Fprintf(w, "  Secrets     %s\n", strings.Join(d.Secrets, ", "))
	}
	if !d.Reachable {
		return
	}
	if d.System != "" {
		fmt.Fprintf(w, "  System      %s\n", d.System)
	}
	if d.Helper != "" {
		fmt.Fprintf(w, "  Helper      %s\n", d.Helper)
	}
	if len(d.Agents) > 0 {
		fmt.Fprintf(w, "  Agents      %s\n", strings.Join(d.Agents, ", "))
	}
	if d.Limits != "" {
		fmt.Fprintf(w, "  Limits      %s\n", d.Limits)
	}
	if d.Draining != "" {
		fmt.Fprintf(w, "  Drain       draining (%s)\n", d.Draining)
	}
}
