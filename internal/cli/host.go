package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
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
			"the EC2 Nitro PCIe slot budget during root setup. --separate-accounts requests the\n" +
			"optional root-owned slot launcher step (not available in release builds yet while\n" +
			"the launcher waits for an outside security review). --account-script print prints a\n" +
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
			labels, err := parseLabels(label)
			if err != nil {
				return err
			}
			nitroSlotsSet := cmd.Flags().Changed("nitro-slots")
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
			if err := validateNewHostName(h.Name); err != nil {
				return err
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
	f.BoolVar(&separateAccounts, "separate-accounts", false, "include the optional root-owned slot launcher step (not available in release builds yet)")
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

func validLabelKey(k string) bool {
	return k != "" && !strings.ContainsAny(k, " \t\r\n=")
}

func parseLabels(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	hint := brand.Name + " host add <name> --label env=dev"
	items, err := parseNameList("--label", values, true, hint)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, kv := range items {
		rawK, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("--label %q must be key=value", kv),
				Hint: hint,
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		k := strings.TrimSpace(rawK)
		if !validLabelKey(k) {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("--label %q is not a valid label key", kv),
				Hint: hint,
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		out[k] = strings.TrimSpace(v)
	}
	return out, nil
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
			g := newGuide(ioFrom(ctx), guideOpts{}, nil)
			g.in, g.out, g.p, g.tty, g.log = p.in, p.out, p, p.on, p.changes()
			hostAddGuide(g)
			if err := g.agents(ctx, h, f); err != nil {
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
		ok, err := p.confirm(ctx, qInstallHelper, q, "a yes to install the helper on "+h.Name)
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

// connectHostWithOptions pins an SSH host's key, probes it, installs the helper
// after consent says yes, prepares the host, and saves it. It updates *h with
// the saved floor and prepared record.
func connectHostWithOptions(ctx context.Context, w io.Writer, pr *prompter, h *client.Host, pinOpts client.PinOptions, opts hostAddOpts, consent func(q string) (bool, error), log *onboard.Log) ([]api.AgentCheck, prepareOutcome, error) {
	req := engine.AddHostRequest{
		Host:             *h,
		Pin:              pinOpts,
		RequestedFloor:   opts.requestedFloor,
		ImagesMode:       opts.imagesMode,
		RootStepMode:     opts.rootStepMode,
		NitroSlots:       opts.nitroSlots,
		SeparateAccounts: opts.separateAccounts,
		NoSandbox:        opts.noSandbox,
		CommandName:      opts.commandName,
		InstallYes:       opts.installYes,
		Interactive:      pr != nil && pr.on,
		LockHeld:         opts.lockHeld,
		InitTimeout:      hostAddInitTimeout,
		RPCTimeout:       hostAddRPCTimeout,
		RuntimeManifest:  runtimeManifestFunc,
		PrepareSandbox:   prepareSandboxBoot,
	}
	var jsonErrOut io.Writer
	if opts.asJSON {
		jsonErrOut = ioFrom(ctx).ErrOut
	}
	res, err := appFromContext(ctx).engine.AddHost(ctx, req, hostAddObserverWithJSON(w, jsonErrOut, pr, consent, log))
	if res.Host.Name != "" {
		*h = res.Host
	}
	prepOut := prepareOutcomeFromEngine(res.Prepare)
	if err != nil {
		var ue *client.UserError
		if pr != nil && errors.As(err, &ue) && ue.Kind == client.KindNeedsAnswer && strings.Contains(ue.Hint, "--host-key") {
			ue.Hint = pr.withFlags("--host-key", "SHA256:…") + " (or " + pr.withFlags("--yes") + " to pin on first use)"
		}
		return nil, prepOut, err
	}
	if opts.outcome != nil {
		*opts.outcome = hostAddOutcome{
			host: res.Host, hostKey: res.HostKey, hostKeySource: res.HostKeySource,
			helper:        appFromContext(ctx).engine.Store().HelperVersionContext(ctx),
			helperOutcome: res.HelperOutcome, osName: res.OS, arch: res.Arch,
			steps: res.Steps, agents: res.Agents, prep: prepOut,
		}
	}
	return res.CleanAgents, prepOut, nil
}

func validateNewHostName(name string) error {
	if client.ValidHostName(name) {
		return nil
	}
	hint := "Use letters, digits, dots, dashes and underscores."
	if strings.EqualFold(name, client.HostAuto) || strings.HasPrefix(name, "-") {
		hint = "Pick another name."
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("%q cannot name a host", name),
		Hint: hint,
		Code: "bad_name",
		Kind: client.KindUsage,
	}
}

func hostLsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Short:   "List hosts",
		Example: "  " + brand.Name + " host ls\n  " + brand.Name + " host ls --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st := storeOf(cmd)
			hosts, err := st.LoadHosts()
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
			healthCache := st.LoadHealthCache()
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
				if err := outPrintf(cmd, "%-16s %-24s %s%s\n", h.Name, h.Target(), trust, extra); err != nil {
					return err
				}
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}
