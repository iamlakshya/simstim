package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/schema"
)

// upgradeOptionsHook lets tests redirect upgrade endpoints, version, binary
// path and release signers to local fixtures without modifying global state.
var upgradeOptionsHook func(client.UpgradeOptions) client.UpgradeOptions

// upgradeHostExec runs `host upgrade` for one saved host during `upgrade`.
// Tests may override it to verify invocation without running an external binary.
var upgradeHostExec func(context.Context, *cobra.Command, string, bool, string, bool) error

func upgradeCmd() *cobra.Command {
	var dryRun, yes, asJSON bool
	var targetVersion string
	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade the client from a verified release and check hosts",
		Long: "Downloads the latest signed release (or the release named by --to) only when\n" +
			"you run this command, checks its SSH signature with ssh-keygen and its\n" +
			"SHA-256 digest, and replaces this binary atomically.\n\n" +
			"After checking the client, it scans your saved hosts without waking stopped\n" +
			"machines, lists any with an older or missing helper, and offers to run\n" +
			"host upgrade on them. Pass --dry-run to see what would change without\n" +
			"downloading a release or modifying any binary or host.",
		Example: "  " + brand.Name + " upgrade\n" +
			"  " + brand.Name + " upgrade --dry-run\n" +
			"  " + brand.Name + " upgrade --to v0.2.0\n" +
			"  " + brand.Name + " upgrade -y --json",
		Args: upgradeArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runUpgrade(cmd.Context(), cmd, targetVersion, dryRun, yes, asJSON)
		},
	}
	cmd.Flags().StringVar(&targetVersion, "to", "", "release tag or version to install, such as v0.2.0 (default: latest)")
	addDryRun(cmd, &dryRun, "show what would change without downloading or modifying anything")
	addYes(cmd, &yes, "upgrade outdated host helpers without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

func upgradeArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if len(args) == 1 && client.ValidHostName(args[0]) {
		return &client.UserError{
			Msg:  fmt.Sprintf("upgrade takes no arguments (to upgrade a host's helper, use host upgrade %s)", args[0]),
			Hint: fmt.Sprintf("%s host upgrade %s", brand.Name, client.ShellQuote(args[0])),
			Code: "bad_args",
			Kind: client.KindUsage,
		}
	}
	if len(args) == 1 {
		return &client.UserError{
			Msg:  fmt.Sprintf("upgrade takes no arguments, and got %q", args[0]),
			Hint: helpOf(cmd),
			Code: "bad_args",
			Kind: client.KindUsage,
		}
	}
	return &client.UserError{
		Msg:  fmt.Sprintf("upgrade takes no arguments, and got %d words", len(args)),
		Hint: helpOf(cmd),
		Code: "bad_args",
		Kind: client.KindUsage,
	}
}

func buildUpgradeOptions(targetVersion string) client.UpgradeOptions {
	opts := client.UpgradeOptions{
		TargetVersion: targetVersion,
		ReleasesURL:   os.Getenv(brand.Env("RELEASES_URL")),
		GitHubToken:   os.Getenv("GITHUB_TOKEN"),
	}
	if upgradeOptionsHook != nil {
		opts = upgradeOptionsHook(opts)
	}
	return opts
}

func runUpgrade(ctx context.Context, cmd *cobra.Command, targetVersion string, dryRun, yes, asJSON bool) error {
	opts := buildUpgradeOptions(targetVersion)
	plan, err := client.ResolveUpgradePlan(ctx, opts)
	if err != nil {
		return err
	}

	if dryRun {
		return runUpgradeDryRun(ctx, cmd, plan, asJSON)
	}

	if plan.ManagedBy == "homebrew" {
		return &client.UserError{
			Msg:  fmt.Sprintf("%s is managed by Homebrew (%s)", brand.Name, client.CleanPath(plan.BinaryPath)),
			Hint: "brew upgrade --cask " + brand.Name,
			Code: "managed_by_homebrew",
			Kind: client.KindRefused,
		}
	}

	p := prompts(cmd)
	action, wantHelper, verified, replaced, err := applyClientUpgrade(ctx, cmd, opts, plan, p)
	if err != nil {
		return err
	}

	statuses, err := probeSavedHostsForUpgrade(ctx, appFromContext(ctx).engine.Store(), wantHelper, plan.TargetVersion)
	if err != nil {
		return err
	}
	if !asJSON {
		printUpgradeHosts(cmd, statuses, false)
	}

	failedHosts, err := maybeUpgradeOutdatedHosts(ctx, cmd, p, plan.BinaryPath, replaced, wantHelper, statuses, yes, asJSON)
	if err != nil {
		return err
	}

	if asJSON {
		res := mapUpgradeResult(plan, action, wantHelper, verified, false, statuses)
		if err := printJSONCmd(cmd, res); err != nil {
			return err
		}
		if len(failedHosts) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	if len(failedHosts) > 0 {
		return &client.UserError{
			Msg:  "host upgrade failed for " + strings.Join(failedHosts, ", "),
			Hint: fmt.Sprintf("%s host upgrade %s", brand.Name, client.ShellQuote(failedHosts[0])),
			Code: "host_upgrade_failed",
		}
	}
	return nil
}

func runUpgradeDryRun(ctx context.Context, cmd *cobra.Command, plan client.UpgradePlan, asJSON bool) error {
	st := appFromContext(ctx).engine.Store()
	wantHelper := ""
	if plan.Action == client.UpgradeActionUpToDate {
		wantHelper = st.HelperVersionContext(ctx)
	}
	statuses, err := probeSavedHostsForUpgrade(ctx, st, wantHelper, plan.TargetVersion)
	if err != nil {
		return err
	}
	if asJSON {
		res := mapUpgradeResult(plan, plan.Action, wantHelper, false, true, statuses)
		return printJSONCmd(cmd, res)
	}
	switch plan.Action {
	case client.UpgradeActionManagedExternally:
		say(cmd, "Dry run: %s %s is managed by Homebrew (%s); run `brew upgrade --cask %s` (latest release: %s).\n",
			brand.Name, plan.CurrentVersion, client.CleanPath(plan.BinaryPath), brand.Name, plan.TargetTag)
	case client.UpgradeActionUpToDate:
		say(cmd, "Dry run: %s %s is already up to date (target: %s).\n",
			brand.Name, plan.CurrentVersion, plan.TargetTag)
	default:
		say(cmd, "Dry run: would upgrade %s from %s to %s (%s).\n",
			brand.Name, plan.CurrentVersion, plan.TargetTag, client.CleanPath(plan.BinaryPath))
	}
	printUpgradeHosts(cmd, statuses, true)
	return nil
}

func applyClientUpgrade(
	ctx context.Context,
	cmd *cobra.Command,
	opts client.UpgradeOptions,
	plan client.UpgradePlan,
	p *prompter,
) (action, wantHelper string, verified, replaced bool, err error) {
	if plan.Action == client.UpgradeActionUpToDate {
		say(cmd, "%s %s is already up to date.\n", brand.Name, plan.CurrentVersion)
		return client.UpgradeActionUpToDate, appFromContext(ctx).engine.Store().HelperVersionContext(ctx), false, false, nil
	}
	say(cmd, "Downloading %s %s (%s)...\n", brand.Name, plan.TargetTag, plan.ArchiveName)
	bin, err := client.DownloadAndVerifyRelease(ctx, opts, plan)
	if err != nil {
		return "", "", false, false, err
	}
	if err := client.InstallBinaryAtomic(plan.BinaryPath, bin); err != nil {
		return "", "", false, false, err
	}
	p.changes().Add("upgraded %s to %s", brand.Name, plan.TargetTag)
	say(cmd, "Upgraded %s from %s to %s (%s): signature and checksum verified.\n",
		brand.Name, plan.CurrentVersion, plan.TargetTag, client.CleanPath(plan.BinaryPath))

	if info, probeErr := client.ProbeBinaryVersion(ctx, plan.BinaryPath); probeErr != nil {
		note(cmd, "upgrade_probe_failed", fmt.Sprintf("Warning: could not read helper version from upgraded %s (%s); checking hosts against release %s instead.",
			brand.Name, client.CleanLine(probeErr.Error()), plan.TargetVersion))
	} else if info.Helper != "" {
		wantHelper = info.Helper
	}
	return client.UpgradeActionUpgraded, wantHelper, true, true, nil
}

func probeSavedHostsForUpgrade(ctx context.Context, st *client.Store, wantHelper, targetVer string) ([]client.HostUpgradeStatus, error) {
	if st == nil {
		st = client.DefaultStore()
	}
	hosts, err := st.LoadHosts()
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return []client.HostUpgradeStatus{}, nil
	}
	return client.ProbeHostsForUpgrade(ctx, hosts, wantHelper, targetVer), nil
}

func printUpgradeHosts(cmd *cobra.Command, statuses []client.HostUpgradeStatus, dryRun bool) {
	if len(statuses) == 0 {
		return
	}
	var need, current, skipped []client.HostUpgradeStatus
	for _, s := range statuses {
		switch {
		case s.NeedsUpgrade():
			need = append(need, s)
		case s.Status == client.HostUpgradeCurrent:
			current = append(current, s)
		default:
			skipped = append(skipped, s)
		}
	}
	if len(need) == 0 && len(skipped) == 0 {
		say(cmd, "All %d saved host(s) already have a matching helper.\n", len(current))
		return
	}
	if len(need) > 0 {
		if dryRun {
			say(cmd, "Hosts needing host upgrade:\n")
		} else {
			say(cmd, "Hosts with an older or missing helper:\n")
		}
		for _, s := range need {
			desc := "no helper installed"
			if s.Installed != "" {
				desc = fmt.Sprintf("helper %s (needs %s)", shown(s.Installed), shown(s.Wanted))
			}
			say(cmd, "  %s  %s\n", shown(s.Host), desc)
		}
		if dryRun {
			say(cmd, "Run after upgrading:\n")
			for _, s := range need {
				say(cmd, "  %s\n", s.Command)
			}
		}
	}
	for _, s := range skipped {
		say(cmd, "  %s  %s (%s)\n", shown(s.Host), s.Status, shown(s.Error))
	}
}

func maybeUpgradeOutdatedHosts(
	ctx context.Context,
	cmd *cobra.Command,
	p *prompter,
	execPath string,
	replaced bool,
	wantHelper string,
	statuses []client.HostUpgradeStatus,
	yes, asJSON bool,
) ([]string, error) {
	var needIdx []int
	for i, s := range statuses {
		if s.NeedsUpgrade() {
			needIdx = append(needIdx, i)
		}
	}
	if len(needIdx) == 0 {
		return nil, nil
	}

	doHosts, err := confirmHostUpgrades(ctx, cmd, p, statuses, needIdx, yes, asJSON)
	if err != nil || !doHosts {
		return nil, err
	}
	return runOutdatedHostUpgrades(ctx, cmd, p, execPath, replaced, wantHelper, statuses, needIdx, asJSON)
}

func confirmHostUpgrades(ctx context.Context, cmd *cobra.Command, p *prompter, statuses []client.HostUpgradeStatus, needIdx []int, yes, asJSON bool) (bool, error) {
	doHosts := yes
	if !yes {
		question := fmt.Sprintf("Run %s host upgrade on these %d hosts now?", brand.Name, len(needIdx))
		if len(needIdx) == 1 {
			question = fmt.Sprintf("Run %s host upgrade %s now?", brand.Name, client.ShellQuote(statuses[needIdx[0]].Host))
		}
		ok, err := p.confirm(ctx, qUpgradeHosts, question, "")
		if err != nil {
			if isCancel(err) {
				return false, p.cancel()
			}
			return false, err
		}
		doHosts = ok
	}
	if !doHosts && !asJSON {
		say(cmd, "Run to update host helpers:\n")
		for _, idx := range needIdx {
			say(cmd, "  %s\n", statuses[idx].Command)
		}
	}
	return doHosts, nil
}

func runOutdatedHostUpgrades(
	ctx context.Context,
	cmd *cobra.Command,
	p *prompter,
	execPath string,
	replaced bool,
	wantHelper string,
	statuses []client.HostUpgradeStatus,
	needIdx []int,
	asJSON bool,
) ([]string, error) {
	execHost := defaultUpgradeHost
	if upgradeHostExec != nil {
		execHost = upgradeHostExec
	}
	var failed []string
	for _, idx := range needIdx {
		if err := upgradeCancelErr(ctx, p); err != nil {
			return failed, err
		}
		name := statuses[idx].Host
		if err := execHost(ctx, cmd, execPath, replaced, name, asJSON); err != nil {
			if cerr := upgradeCancelErr(ctx, p); cerr != nil {
				return failed, cerr
			}
			statuses[idx].Status = client.HostUpgradeFailed
			statuses[idx].Error = err.Error()
			failed = append(failed, name)
			if !asJSON {
				say(cmd, "  %s  failed: %s\n", shown(name), shown(err.Error()))
			}
			continue
		}
		statuses[idx].Status = client.HostUpgradeUpgraded
		if wantHelper != "" {
			statuses[idx].Installed = wantHelper
		}
		statuses[idx].Command = ""
		statuses[idx].Error = ""
	}
	return failed, nil
}

func upgradeCancelErr(ctx context.Context, p *prompter) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if stopped(ctx) {
		return p.cancel()
	}
	return nil
}

const (
	externalHostUpgradeTimeout   = 20 * time.Minute
	externalHostUpgradeWaitDelay = 2 * time.Second
)

func defaultUpgradeHost(ctx context.Context, cmd *cobra.Command, execPath string, replaced bool, hostName string, asJSON bool) error {
	if replaced {
		return runExternalHostUpgrade(ctx, cmd, execPath, hostName, asJSON, externalHostUpgradeTimeout)
	}
	return runHostUpgrade(ctx, cmd, hostName, hostUpgradeOpts{quiet: asJSON})
}

func runExternalHostUpgrade(ctx context.Context, cmd *cobra.Command, execPath, hostName string, asJSON bool, timeout time.Duration) error {
	uctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"host", "upgrade", hostName, "--no-input"}
	sub := exec.CommandContext(uctx, execPath, args...)
	sub.Env = appFromContext(ctx).engine.Store().SubprocessEnv(os.Environ())
	sub.WaitDelay = externalHostUpgradeWaitDelay
	if !asJSON {
		ios := ioOf(cmd)
		sub.Stdout = ios.ErrOut
		sub.Stderr = ios.ErrOut
		if err := sub.Run(); err != nil {
			cause := err
			if uctx.Err() != nil {
				cause = uctx.Err()
			}
			return fmt.Errorf("%s host upgrade %s: %w", brand.Name, hostName, cause)
		}
		return nil
	}
	stderr := ring.NewTailBuffer(maxForwardStderrBytes)
	sub.Stderr = stderr
	if err := sub.Run(); err != nil {
		cause := err
		if uctx.Err() != nil {
			cause = uctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			prefix := fmt.Sprintf("%s host upgrade %s: %v", brand.Name, hostName, cause)
			const sep = ": "
			if budget := maxForwardStderrBytes - len(prefix) - len(sep); budget > 0 {
				if len(msg) > budget {
					msg = trimUTF8Suffix(msg, budget)
				}
				return fmt.Errorf("%s host upgrade %s: %w%s%s", brand.Name, hostName, cause, sep, msg)
			}
		}
		return fmt.Errorf("%s host upgrade %s: %w", brand.Name, hostName, cause)
	}
	return nil
}

func trimUTF8Suffix(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func mapUpgradeResult(
	plan client.UpgradePlan,
	action, helper string,
	verified, dryRun bool,
	statuses []client.HostUpgradeStatus,
) schema.UpgradeResult {
	hosts := make([]schema.UpgradeHost, len(statuses))
	for i, s := range statuses {
		hosts[i] = schema.UpgradeHost{
			Host:      s.Host,
			Installed: s.Installed,
			Wanted:    s.Wanted,
			Status:    s.Status,
			Command:   s.Command,
			Error:     s.Error,
		}
	}
	return schema.UpgradeResult{
		V:              schema.Version,
		DryRun:         dryRun,
		CurrentVersion: plan.CurrentVersion,
		TargetVersion:  plan.TargetVersion,
		TargetTag:      plan.TargetTag,
		Action:         action,
		BinaryPath:     plan.BinaryPath,
		ManagedBy:      plan.ManagedBy,
		Helper:         helper,
		Verified:       verified,
		Hosts:          hosts,
	}
}
