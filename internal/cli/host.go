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
	"github.com/iamlakshya/simstim/internal/client/helpers"
	"github.com/iamlakshya/simstim/internal/onboard"
)

func hostCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "host",
		Short: "Add, create, list, test and remove hosts",
		Example: "  " + brand.Name + " host add my-vps\n" +
			"  " + brand.Name + " host ls",
	}
	cmd.AddCommand(hostAddCmd(), hostPrepareCmd(), hostDefaultCmd(), hostLsCmd(), hostShowCmd(), hostSetCmd(), hostUpgradeCmd(), hostRmCmd(), hostRekeyCmd(), hostTestCmd(), hostDoctorCmd(), hostRestoreCmd(), hostAlertsCmd(),
		hostCreateCmd(), hostDestroyCmd(), hostIdleCmd(),
		hostProviderCmd("start", "Start the host through its provider or provider script", ""),
		hostProviderCmd("stop", "Stop the host through its provider or provider script",
			"Stops the host through its provider or provider script. A VM's sessions stop too, and a sandbox's are paused."),
		hostProviderCmd("status", "Ask the provider or provider script whether the host is running", ""))
	return cmd
}

func hostAddCmd() *cobra.Command {
	var sshConfig, providerScript, hostKey, floor, imagesMode, rootStepMode, accountScriptMode string
	var label []string
	var nitroSlots int
	var yes, wake, trusted, noSandbox, separateAccounts, asJSON bool
	var loc localMacOpts
	cmd := &cobra.Command{
		Use:   "add [<name>] [<ssh-target>]",
		Short: "Connect a host: check it, install the helper, prepare it",
		Long: "Connect a host, pin its SSH host key, install the helper and prepare it for sandboxes.\n" +
			"The ssh target is a Host from your SSH config, or user@host. It defaults to the name.\n" +
			"--ssh-config adds an extra SSH config file, for example a repo's own. --host-key pins\n" +
			"the host key with the given SHA256 fingerprint instead of asking OpenSSH. --trusted\n" +
			"marks the host as trusted (you control root on it); SSH hosts default to untrusted,\n" +
			"while --local defaults to trusted (--trusted=false overrides). --images chooses how\n" +
			"sandbox runtime files reach the host: auto (default), host or laptop. --root-step\n" +
			"chooses what to do with optional root setup: run, print or skip. --nitro-slots raises\n" +
			"the EC2 Nitro PCIe slot budget during root setup. --separate-accounts includes the\n" +
			"optional root-owned slot launcher step. --account-script print prints a\n" +
			"reviewable Linux account, sshd drop-in and undo script and exits without connecting.\n" +
			"--no-sandbox keeps the pre-sandbox flow.\n\n" +
			"On a Mac, --local sets up this Mac as a host in a pinned Lima VM under your own account,\n" +
			"started automatically with limactl autostart.",
		Example: "  " + brand.Name + " host add my-vps\n" +
			"  " + brand.Name + " host add my-vps dev@203.0.113.10\n" +
			"  " + brand.Name + " host add my-vps dev@203.0.113.10 --host-key SHA256:… --trusted\n" +
			"  " + brand.Name + " host add my-vps --account-script print\n" +
			"  " + brand.Name + " host add --local",
		Args: cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			labels := parseLabels(label)
			nitroSlotsSet := cmd.Flags().Changed("nitro-slots")
			var err error
			floor, imagesMode, rootStepMode, err = validateHostAddFlags(floor, imagesMode, rootStepMode, noSandbox, separateAccounts, nitroSlots, nitroSlotsSet)
			if err != nil {
				return err
			}
			accountScriptMode, err = parseAccountScriptFlag(accountScriptMode)
			if err != nil {
				return err
			}
			loc.imagesMode = imagesMode
			loc.rootStepMode = rootStepMode
			loc.noSandbox = noSandbox
			if loc.local {
				if sshConfig != "" || hostKey != "" || providerScript != "" || wake || accountScriptMode != "" || nitroSlotsSet || separateAccounts {
					return &client.UserError{
						Msg:  "--local cannot be combined with --ssh-config, --host-key, --provider-script, --wake, --account-script, --nitro-slots or --separate-accounts",
						Hint: brand.Name + " host add --local",
						Code: "bad_flag",
						Kind: client.KindUsage,
					}
				}
				return addLocalMacHost(cmd, args, loc, labels, floor, defaultTrueFlag(cmd, "trusted", trusted), yes)
			}
			if err := checkNonLocalFlags(cmd); err != nil {
				return err
			}
			if accountScriptMode != "" {
				return runHostAddAccountScript(cmd, args)
			}
			if len(args) == 0 {
				return &client.UserError{
					Msg:  "host add needs a host name, or --local for this Mac",
					Hint: brand.Name + " host add my-vps (or " + brand.Name + " host add --local on a Mac)",
					Code: "missing_name",
					Kind: client.KindUsage,
				}
			}
			h := client.Host{Name: args[0], SSH: args[0], SSHConfig: sshConfig, Labels: labels, WallFloor: floor, Trusted: trusted}
			if providerScript != "" {
				h.Provider = &client.Provider{Script: providerScript, WakeOnAttach: wake}
			}
			if len(args) == 2 {
				h.SSH = args[1]
			}
			if !client.ValidHostName(h.Name) {
				hint := "Use letters, digits, dots, dashes and underscores."
				if strings.EqualFold(h.Name, client.HostAuto) || strings.HasPrefix(h.Name, "-") {
					hint = "Pick another name."
				}
				return &client.UserError{Msg: fmt.Sprintf("%q cannot name a host", h.Name), Hint: hint, Code: "bad_name", Kind: client.KindUsage}
			}
			var out hostAddOutcome
			if err := addHostWithOptions(cmd.Context(), prompts(cmd), h, hostAddOpts{
				hostKey:          hostKey,
				requestedFloor:   floor,
				imagesMode:       imagesMode,
				rootStepMode:     rootStepMode,
				nitroSlots:       nitroSlots,
				separateAccounts: separateAccounts,
				noSandbox:        noSandbox,
				installYes:       yes,
				skipAgents:       yes,
				asJSON:           asJSON,
				outcome:          &out,
			}); err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, mapHostAddResult(out, false, ""))
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&sshConfig, "ssh-config", "", "an extra SSH config file to include")
	f.StringVar(&hostKey, "host-key", "", "pin the host key with this SHA256 fingerprint (SHA256:…)")
	addLabel(cmd, &label, "labels, for example provider=gcp,region=eu")
	addYes(cmd, &yes, "install the helper without asking, pin an unknown host key on first use, and offer no agents to install")
	f.StringVar(&providerScript, "provider-script", "", "a script that starts and stops the host (see examples/providers)")
	f.BoolVar(&wake, "wake", false, "start the host through its provider script when it does not answer")
	f.StringVar(&floor, "floor", "", "weakest sandbox level to pin: none, process, gvisor or microvm")
	addImages(cmd, &imagesMode, "how runtime files reach the host: auto, host or laptop")
	addRootStep(cmd, &rootStepMode, "what to do with optional root steps: run, print or skip")
	f.StringVar(&accountScriptMode, "account-script", "", "print a dedicated Linux account, sshd drop-in and undo script without connecting: print")
	f.IntVar(&nitroSlots, "nitro-slots", 0, "EC2 Nitro: raise PCIe slot budget during root setup (whole number above 0; donates 128 MiB per 8 extra slots until reboot)")
	f.BoolVar(&separateAccounts, "separate-accounts", false, "include the optional root-owned slot launcher step")
	f.BoolVar(&noSandbox, "no-sandbox", false, "keep the pre-sandbox flow without sandbox prepare")
	f.BoolVar(&trusted, "trusted", false, "mark the host as trusted (default false for SSH, true for --local; pass --trusted=false to override)")
	f.BoolVar(&loc.local, "local", false, "set up this Mac as a host in a pinned Lima VM")
	addCPUs(cmd, &loc.cpus, 0, "--local: VM CPUs (default: under half of this Mac)")
	addMemory(cmd, &loc.memory, "", "--local: VM memory `size`, such as 8G (default: under half of this Mac)")
	addDisk(cmd, &loc.disk, "", "--local: VM disk `size`, such as 40G (sparse, default 40G)")
	f.StringVar(&loc.autostart, "autostart", "", "--local: start VM automatically: boot, login or off (default boot)")
	f.StringVar(&loc.idleStop, "idle-stop", "", "--local: idle power-off time, or never (default never)")
	addJSON(cmd, &asJSON)
	return cmd
}

// hostAddGuide changes the guide that host add offers agents with. Tests
// replace its sessions and its checks.
var hostAddGuide = func(*guide) {}

// runtimeManifestFunc returns the client's release runtime manifest for host
// add and host upgrade. Tests replace it to verify runtime delivery end to end.
var runtimeManifestFunc = client.DefaultRuntimeManifest

// addHost connects h and saves it. Its progress goes to stderr. Unless yes,
// it asks p before it installs the helper, and with input on it offers the
// agents that the host lacks, as setup does.
func addHost(ctx context.Context, p *prompter, h client.Host, yes bool) error {
	return addHostWithOptions(ctx, p, h, hostAddOpts{requestedFloor: h.WallFloor, installYes: yes, skipAgents: yes})
}

func addHostWithOptions(ctx context.Context, p *prompter, h client.Host, opts hostAddOpts) error {
	w := ioFrom(ctx).ErrOut
	if opts.asJSON {
		w = io.Discard
	}
	consent := installConsent(ctx, p, h, opts.installYes)
	pinOpts := client.PinOptions{
		HostKey:        opts.hostKey,
		AcceptFirstUse: opts.installYes || (h.Machine != nil && h.Machine.Provider == "lima"),
		Interactive:    p.on,
	}
	// connectHostWithOptions records each change in p's log as it makes it, so a
	// cancel at any point after it says so.
	checks, prepOut, err := connectHostWithOptions(ctx, w, p, &h, pinOpts, opts, consent, p.changes())
	if err != nil {
		if isCancel(err) || ctx.Err() != nil {
			return p.cancelOf(err)
		}
		return err
	}
	if opts.asJSON {
		return nil
	}
	report := onboard.HostAgents(h.Name, h.WallFloor, hostReportArch(h, prepOut), checks)
	if report.Walled || checks != nil {
		fmt.Fprintln(w, "\nAgents:")
		printAgentLines(w, report.Lines)
	}
	if !report.Walled && !opts.skipAgents && p.asks(qAddAgents) {
		// The flow records each install in p's log as it makes it.
		f := onboard.NewFlow(h.Name, checks, p.changes())
		f.NoLogin = true
		if f.Missing() {
			g := newGuide(ctx, guideOpts{}, nil)
			g.in, g.out, g.p, g.tty, g.log = p.in, p.out, p, p.on, p.changes()
			hostAddGuide(g)
			if err := g.agents(h, f); err != nil {
				if isCancel(err) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
					// The host is saved, maybe its helper and some agents
					// installed: the cancel says so (cli-spec 6.2, rule 6).
					return p.cancelOf(err)
				}
				return err
			}
		}
	}
	printHostAddReadySummary(w, h, prepOut)
	return nil
}

func hostReportArch(h client.Host, out prepareOutcome) string {
	if h.Prepared != nil && strings.TrimSpace(h.Prepared.Arch) != "" {
		return strings.TrimSpace(h.Prepared.Arch)
	}
	return strings.TrimSpace(out.arch)
}

// installConsent is host add's question before it installs the helper on
// h: yes answers it. A cancel of ctx that came with the yes, after the
// question saw its answer, installs nothing.
func installConsent(ctx context.Context, p *prompter, h client.Host, yes bool) func(q string) (bool, error) {
	return func(q string) (bool, error) {
		if yes {
			return true, nil
		}
		ok, err := p.confirm(qInstallHelper, q, "a yes to install the helper on "+h.Name)
		switch {
		case err != nil:
			return false, err
		case !ok:
			return false, p.cancel()
		case stopped(ctx):
			// A signal that came with the yes: install nothing.
			return false, errInterrupted
		}
		return true, nil
	}
}

// pinBeforeConnect pins the SSH host key for h before probing it, and reports
// whether a new pin file was written so connectHostWithPin can remove it on failure.
func pinBeforeConnect(ctx context.Context, pr *prompter, h client.Host, opts client.PinOptions, step func(string, ...any)) (client.PinResult, error) {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return client.PinResult{}, nil
	}
	pin, err := client.PinHostKey(ctx, h, opts)
	if err != nil {
		var ue *client.UserError
		if pr != nil && errors.As(err, &ue) && ue.Kind == client.KindNeedsAnswer {
			ue.Hint = pr.withFlags("--host-key", "SHA256:…") + " (or " + pr.withFlags("--yes") + " to pin on first use)"
		}
		return client.PinResult{}, err
	}
	switch pin.Source {
	case client.PinOnFirstUse:
		step("✓ host key %s pinned on first use. Check it on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", pin.Fingerprint)
	case client.PinExisting:
		step("✓ host key %s already pinned", pin.Fingerprint)
	default:
		step("✓ host key %s pinned (%s)", pin.Fingerprint, pin.Source)
	}
	return pin, nil
}

// connectHostWithPin pins an SSH host's key, probes it, installs the helper
// after consent says yes, prepares the host, and saves it. It updates *h with
// the saved floor and prepared record.
func connectHostWithPin(ctx context.Context, w io.Writer, pr *prompter, h *client.Host, pinOpts client.PinOptions, consent func(q string) (bool, error), log *onboard.Log) ([]api.AgentCheck, prepareOutcome, error) {
	return connectHostWithOptions(ctx, w, pr, h, pinOpts, hostAddOpts{}, consent, log)
}

func connectHostWithOptions(ctx context.Context, w io.Writer, pr *prompter, h *client.Host, pinOpts client.PinOptions, opts hostAddOpts, consent func(q string) (bool, error), log *onboard.Log) ([]api.AgentCheck, prepareOutcome, error) {
	step := func(format string, a ...any) { fmt.Fprintf(w, "  "+format+"\n", a...) }
	fmt.Fprintf(w, "Connecting to %s (%s)…\n", h.Name, h.Target())
	start := time.Now()
	pctx, pcancel := context.WithTimeout(ctx, 60*time.Second)
	saved := false
	pin, err := pinBeforeConnect(pctx, pr, *h, pinOpts, step)
	if err != nil {
		pcancel()
		return nil, prepareOutcome{}, err
	}
	if pin.Created {
		defer func() {
			if !saved {
				_ = client.RemovePin(ctx, h.Name)
			}
		}()
	}
	s, err := client.HostTransport(pctx, *h, true)
	if err != nil {
		pcancel()
		return nil, prepareOutcome{}, err
	}
	p, err := client.Probe(pctx, s)
	pcancel()
	if err != nil {
		return nil, prepareOutcome{}, err
	}
	step("✓ connected in %s: %s/%s", time.Since(start).Round(time.Millisecond), p.OS, p.Arch)
	var baseline client.HostBaseline
	var hasBaseline bool
	helperOutcome := "unchanged"
	if !p.Installed {
		if err := installHostHelper(ctx, w, s, *h, p, consent, step, log, &baseline, &hasBaseline); err != nil {
			return nil, prepareOutcome{}, err
		}
		if p.DigestMismatch {
			helperOutcome = "reinstalled"
		} else {
			helperOutcome = "installed"
		}
	} else {
		step("✓ %s %s is already installed", brand.HostBinary, client.HelperVersion())
		baseline, hasBaseline = captureAddBaseline(ctx, s)
	}
	dctx, dcancel := context.WithTimeout(ctx, hostAddInitTimeout)
	defer dcancel()
	stopSSHMaster(dctx, *h)
	conn, err := client.Dial(dctx, *h, true)
	if err != nil {
		return nil, prepareOutcome{}, err
	}
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	res, err := conn.Setup(dctx)
	if err != nil {
		return nil, prepareOutcome{}, err
	}
	cleanSteps := client.CleanChecks(res.Steps)
	for _, s := range cleanSteps {
		mark := "✓"
		if !s.OK {
			mark = "✕"
		}
		step("%s %s: %s", mark, s.Name, s.Detail)
		if !s.OK && s.Fix != "" {
			step("  Try: %s", s.Fix)
		}
	}
	d, err := conn.Doctor(dctx)
	if err != nil {
		return nil, prepareOutcome{}, err
	}
	dcancel()
	step("✓ %s, %d CPUs, %.1f GiB, %.1f GiB of it for sessions", client.CleanLine(d.Distro), d.CPUs, float64(d.MemTotal)/(1<<30), float64(d.MemoryMax)/(1<<30))
	prepOut, err := prepareHostSandboxes(ctx, w, pr, s, &conn, h, p.OS, p.Arch, opts, log)
	if err != nil {
		return nil, prepOut, err
	}
	prepOut.arch = firstNonEmpty(prepOut.arch, p.Arch, d.Arch)
	actx, acancel := context.WithTimeout(ctx, hostAddRPCTimeout)
	checks, _ := conn.AgentChecks(actx)
	acancel()
	// A cancel that came during the checks saves nothing (SaveHost).
	if err := client.SaveHost(ctx, *h); err != nil {
		return nil, prepOut, err
	}
	if hasBaseline {
		_ = client.SaveBaseline(h.Name, baseline)
	}
	saved = true
	log.Add("saved the host %s", h.Name)
	cleanAgents := client.CleanAgentChecks(checks)
	if opts.outcome != nil {
		*opts.outcome = hostAddOutcome{
			host: *h, hostKey: pin.Fingerprint, hostKeySource: pinSourceName(pin.Source),
			helperOutcome: helperOutcome, osName: firstNonEmpty(p.OS, d.OS), arch: prepOut.arch,
			steps: res.Steps, agents: checks, prep: prepOut,
		}
	}
	return cleanAgents, prepOut, nil
}

func captureAddBaseline(ctx context.Context, s client.Transport) (client.HostBaseline, bool) {
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, err := client.CaptureBaseline(bctx, s)
	if err != nil {
		return client.HostBaseline{}, false
	}
	return b, true
}

func installHostHelper(ctx context.Context, w io.Writer, s client.Transport, h client.Host, p client.Platform, consent func(q string) (bool, error), step func(string, ...any), log *onboard.Log, baseline *client.HostBaseline, hasBaseline *bool) error {
	if p.DigestMismatch {
		step("✕ %s %s on %s does not match this client's digest; reinstalling", brand.HostBinary, client.HelperVersion(), h.Name)
	}
	bin, ok := helpers.For(p.OS, p.Arch)
	if !ok {
		return &client.UserError{Msg: fmt.Sprintf("no helper for %s/%s in this build", p.OS, p.Arch), Hint: "Use a Linux host on amd64 or arm64.", Code: "no_helper"}
	}
	fmt.Fprintf(w, "\n%s needs a small helper on the host to keep sessions alive.\n", brand.DisplayName)
	fmt.Fprintf(w, "    What   %s %s, %.1f MB, SHA-256 checked\n", brand.HostBinary, client.HelperVersion(), float64(len(bin))/1e6)
	fmt.Fprintf(w, "    Where  ~/.local/share/%s/bin/%s/\n", brand.Name, client.HelperVersion())
	fmt.Fprintf(w, "    Also   keep sessions running after you log out, and install this\n")
	fmt.Fprintf(w, "           terminal's terminfo\n")
	fmt.Fprintf(w, "  Nothing listens on the network. To remove everything later, run `%s host rm %s --purge`.\n\n", brand.Name, client.ShellQuote(h.Name))
	ok, err := consent("Install it?")
	if err != nil {
		return err
	}
	if !ok {
		return &client.UserError{Msg: "cancelled; nothing was installed", Hint: brand.Name + " host add " + h.Name, Code: "cancelled", Kind: client.KindCancelled}
	}
	*baseline, *hasBaseline = captureAddBaseline(ctx, s)
	ictx, icancel := context.WithTimeout(ctx, 5*time.Minute)
	err = client.Install(ictx, s, p)
	icancel()
	if err != nil {
		return err
	}
	step("✓ installed %s %s", brand.HostBinary, client.HelperVersion())
	log.Add("installed the helper on %s", h.Name)
	return nil
}

func hostLsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Short:   "List hosts",
		Example: "  " + brand.Name + " host ls\n  " + brand.Name + " host ls --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			hosts, err := client.LoadHosts()
			if err != nil {
				return err
			}
			if asJSON {
				// Each host has its keys in snake_case, and in Go form until
				// the end of the old form.
				warnOld(cmd, oldHostKeys)
				objs := make([]legacyHostListEntry, len(hosts))
				for i, h := range hosts {
					objs[i] = hostObject(h)
				}
				return printJSONCmd(cmd, objs)
			}
			if len(hosts) == 0 {
				say(cmd, "No hosts yet. Add one with `%s host add <name>`.\n", brand.Name)
				return nil
			}
			healthCache := client.LoadHealthCache()
			for _, h := range hosts {
				trust := "untrusted"
				if h.Trusted {
					trust = "trusted"
				}
				extra := ""
				if h.IsSessionMachine() {
					extra = "  machine"
				}
				if h.SSHConfig != "" {
					extra += "  (+ " + h.SSHConfig + ")"
				}
				if ch, ok := healthCache[h.Name]; ok {
					if summary := client.FormatHealthSummary(ch.Health); summary != "" {
						extra += "  [" + shown(summary) + "]"
					}
				}
				outPrintf(cmd, "%-16s %-24s %s%s\n", h.Name, h.Target(), trust, extra)
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}
