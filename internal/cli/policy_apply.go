package cli

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

const maxHostFanout = 12

func policyApplyCmd() *cobra.Command {
	var dryRun, yes, asJSON bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Preview and apply current policy files to running sandboxes",
		Long: "Compares each running walled sandbox against the current config.toml and hosts.toml\n" +
			"layers, shows what would change live and what waits for the next start, asks to\n" +
			"confirm, and sends policy.replace in parallel. Pass --dry-run to preview without\n" +
			"sending, or -y to send without asking.",
		Example: "  " + brand.Name + " policy apply\n" +
			"  " + brand.Name + " policy apply --dry-run\n" +
			"  " + brand.Name + " policy apply -y --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyApply(cmd, dryRun, yes, asJSON)
		},
	}
	addDryRun(cmd, &dryRun, "show what would change without sending anything")
	addYes(cmd, &yes, "send policy changes to running sandboxes without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyApply(cmd *cobra.Command, dryRun, yes, asJSON bool) error {
	st := storeOf(cmd)
	rawSettings, err := st.LoadSettingsRawStrict()
	if err != nil {
		return err
	}
	hosts, err := st.LoadHosts()
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyApplyResult{V: schema.Version, DryRun: dryRun, Changes: []schema.PolicyDiff{}})
		}
		say(cmd, "No hosts configured.\n")
		return nil
	}

	diffs, unreached := collectPolicyApplyDiffs(cmd.Context(), hosts, rawSettings)
	if len(diffs) == 0 {
		return finishPolicyApplyNoDiffs(cmd, dryRun, yes, asJSON, unreached)
	}

	if !asJSON {
		printPolicyApplyDiffs(cmd, diffs)
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyApplyResult{V: schema.Version, DryRun: true, Changes: mapPolicyDiffs(diffs), Unreached: unreached})
		}
		if len(unreached) > 0 {
			say(cmd, "Could not reach: %s.\n", strings.Join(unreached, ", "))
		}
		say(cmd, "Dry run: no changes sent.\n")
		return nil
	}
	if !yes {
		noun := fmt.Sprintf("%d %s", len(diffs), plural(len(diffs), "sandbox", "sandboxes"))
		ok, err := prompts(cmd).confirm(cmd.Context(), qPolicyApply, "Send these changes to "+noun+"?", "a yes to send changes to "+noun)
		if err != nil {
			return err
		}
		if !ok {
			return cancelled()
		}
	}

	unlock, err := client.LockPolicy(cmd.Context())
	if err != nil {
		return err
	}
	defer unlock()

	pushRes, err := client.PushPolicyToHosts(cmd.Context(), hosts, client.PolicyScope{Kind: "all"}, true)
	if err != nil {
		return err
	}
	if asJSON {
		if err := printJSONCmd(cmd, schema.PolicyApplyResult{
			V:         schema.Version,
			Changes:   mapPolicyDiffs(diffs),
			Updated:   mapPolicyPushUpdates(pushRes.Updated),
			Failed:    mapPolicyPushFailures(pushRes.Failed),
			Unreached: pushRes.Unreached,
		}); err != nil {
			return err
		}
		if len(pushRes.Failed) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(nil, pushRes.Failed)
}

type hostPolicyDiffs struct {
	host      string
	diffs     []client.SessionPolicyDiff
	unreached bool
}

func collectPolicyApplyDiffs(ctx context.Context, hosts []client.Host, rawSettings client.Settings) ([]client.SessionPolicyDiff, []string) {
	outs := make([]hostPolicyDiffs, len(hosts))
	sem := make(chan struct{}, maxHostFanout)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host client.Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				outs[idx] = hostPolicyDiffs{host: host.Name, unreached: true}
				return
			}
			outs[idx] = collectOneHostPolicyDiffs(ctx, host, rawSettings)
		}(i, h)
	}
	wg.Wait()

	var diffs []client.SessionPolicyDiff
	var unreached []string
	for _, o := range outs {
		diffs = append(diffs, o.diffs...)
		if o.unreached {
			unreached = append(unreached, o.host)
		}
	}
	sort.Strings(unreached)
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].Host != diffs[j].Host {
			return diffs[i].Host < diffs[j].Host
		}
		return diffs[i].SessionID < diffs[j].SessionID
	})
	return diffs, unreached
}

func collectOneHostPolicyDiffs(ctx context.Context, host client.Host, rawSettings client.Settings) hostPolicyDiffs {
	out := hostPolicyDiffs{host: host.Name}
	hctx, cancel := context.WithTimeout(ctx, client.PolicyPushHostTimeout)
	defer cancel()
	conn, err := client.Dial(client.WithoutWake(hctx), host, false)
	if err != nil {
		out.unreached = true
		return out
	}
	defer conn.Close()
	list, err := listSessions(hctx, conn)
	if err != nil {
		out.unreached = true
		return out
	}
	for _, sess := range list {
		if !client.IsRunningWalledPrimary(sess) || sess.LayersHash == "" {
			continue
		}
		localLayers, _, localHash, lerr := client.SessionConfigLayers(rawSettings, &host, sess)
		if lerr != nil {
			out.diffs = append(out.diffs, client.SessionPolicyDiff{
				Host:       host.Name,
				SessionID:  sess.ID,
				Session:    sess.Name,
				MergeError: lerr.Error(),
			})
			continue
		}
		if localHash == "" || localHash == sess.LayersHash {
			continue
		}
		if !conn.HasFeature(api.FeaturePolicy) {
			out.unreached = true
			return out
		}
		snap, serr := conn.PolicyList(hctx, sess.ID)
		if serr != nil {
			if isPolicySessionGoneErr(serr) {
				continue
			}
			out.unreached = true
			return out
		}
		out.diffs = append(out.diffs, client.DiffSessionLayers(host.Name, sess, localLayers, snap.Layers))
	}
	return out
}

func isPolicySessionGoneErr(err error) bool {
	var ue *client.UserError
	return errors.As(err, &ue) && (ue.Code == "not_found" || ue.Code == "session_gone")
}

func printPolicyApplyDiffs(cmd *cobra.Command, diffs []client.SessionPolicyDiff) {
	out := ioOf(cmd).Out
	for _, d := range diffs {
		name := shown(d.Session)
		if name == "" {
			name = shown(d.SessionID)
		}
		header := fmt.Sprintf("%s/%s", shown(d.Host), name)
		if len(d.ChangedLayers) > 0 {
			header += "  (changed: " + strings.Join(d.ChangedLayers, ", ") + ")"
		}
		fmt.Fprintln(out, header)
		if d.MergeError != "" {
			fmt.Fprintf(out, "  merge error: %s\n", shown(d.MergeError))
			continue
		}
		for _, ch := range d.LiveChanges {
			fmt.Fprintf(out, "  %s\n", shown(ch))
		}
		for _, ns := range d.NextStart {
			fmt.Fprintf(out, "  %s\n", shown(ns))
		}
		if len(d.LiveChanges) == 0 && len(d.NextStart) == 0 {
			fmt.Fprintln(out, "  layers updated")
		}
	}
}

func reportPolicyPushResult(cmd *cobra.Command, res client.PolicyPushResult) {
	for _, u := range res.Updated {
		name := shown(u.Session)
		if name == "" {
			name = shown(u.SessionID)
		}
		short := u.LayersHash
		if len(short) > 12 {
			short = short[:12]
		}
		if len(u.NextStart) > 0 {
			say(cmd, "Updated %s/%s (%s); at the next start: %s.\n", shown(u.Host), name, short, strings.Join(u.NextStart, ", "))
		} else {
			say(cmd, "Updated %s/%s (%s).\n", shown(u.Host), name, short)
		}
	}
	for _, f := range res.Failed {
		name := shown(f.Session)
		if name == "" {
			name = shown(f.SessionID)
		}
		say(cmd, "Could not update %s/%s: %s.\n", shown(f.Host), name, shown(f.Error))
	}
	if len(res.Unreached) > 0 {
		say(cmd, "Could not reach %s; will apply at next contact.\n", strings.Join(res.Unreached, ", "))
	}
}

func pushPolicyAfterFileEdit(ctx context.Context, st *client.Store, scope client.PolicyScope) (client.PolicyPushResult, error) {
	hosts, err := st.LoadHosts()
	if err != nil {
		return client.PolicyPushResult{}, err
	}
	if len(hosts) == 0 {
		return client.PolicyPushResult{}, nil
	}
	return client.PushPolicyToHosts(ctx, hosts, scope, false)
}

func policyPushError(pushErr error, failed []client.PolicyPushFailure) error {
	if pushErr != nil {
		var ue *client.UserError
		if errors.As(pushErr, &ue) {
			return pushErr
		}
		return &client.UserError{
			Msg:  "saved the policy change, but live update failed: " + pushErr.Error(),
			Hint: brand.Name + " policy apply",
			Code: "policy_push_failed",
		}
	}
	if len(failed) > 0 {
		return &client.UserError{
			Msg:  fmt.Sprintf("live policy update failed for %d %s", len(failed), plural(len(failed), "sandbox", "sandboxes")),
			Hint: brand.Name + " policy apply",
			Code: "policy_push_failed",
		}
	}
	return nil
}

func policyLockdownCmd() *cobra.Command {
	var hostName, confirm string
	var off, asJSON bool
	cmd := &cobra.Command{
		Use:   "lockdown",
		Short: "Pause session allowances and refuse unknown network destinations",
		Long: "Adds a lockdown layer to every running sandbox (preset locked, unknown deny,\n" +
			"session allows paused while session denies stay in force) and records it on this\n" +
			"laptop and each reached host so later starts receive it too. Pass --off to lift\n" +
			"lockdown after typing lockdown (or passing --confirm=lockdown).",
		Example: "  " + brand.Name + " policy lockdown\n" +
			"  " + brand.Name + " policy lockdown --host my-vps\n" +
			"  " + brand.Name + " policy lockdown --off --confirm=lockdown",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyLockdown(cmd, strings.TrimSpace(hostName), off, confirm, asJSON)
		},
	}
	addHostFlag(cmd, &hostName, "lock down or lift only this host")
	cmd.Flags().BoolVar(&off, "off", false, "lift an active lockdown")
	addConfirm(cmd, &confirm, "with --off, pass lockdown to lift without a prompt")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyLockdown(cmd *cobra.Command, hostName string, off bool, confirm string, asJSON bool) error {
	if !off && confirm != "" {
		return &client.UserError{
			Msg:  "--confirm applies only with --off",
			Hint: brand.Name + " policy lockdown --off --confirm=lockdown",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if off {
		if err := confirmLockdownOff(cmd, confirm); err != nil {
			return err
		}
	}
	st := storeOf(cmd)
	hosts, err := st.LoadHosts()
	if err != nil {
		return err
	}
	if hostName != "" {
		h, err := st.FindHost(hostName)
		if err != nil {
			return fromFlag(err, "host")
		}
		hosts = []client.Host{h}
	}
	res, err := appFrom(cmd).engine.ApplyLockdownToHosts(cmd.Context(), hosts, hostName, !off)
	if err != nil {
		return err
	}
	if !off && len(res.Unreached) > 0 {
		first := res.Unreached[0]
		names := strings.Join(res.Unreached, ", ")
		return &client.UserError{
			Msg:  fmt.Sprintf("the lockdown did not reach %s, so its sandboxes still run without it", names),
			Hint: fmt.Sprintf("Run %s policy lockdown again when %s is back, or %s host doctor %s.", brand.Name, client.ShellWord(first), brand.Name, client.ShellWord(first)),
			Code: "policy_unreached",
			Kind: client.KindFailed,
		}
	}
	if asJSON {
		return printJSONCmd(cmd, schema.PolicyLockdownResult{
			V:         schema.Version,
			Enabled:   res.Enabled,
			Hosts:     mapLockdownHostResults(res.Hosts),
			Unreached: res.Unreached,
		})
	}
	totalUpdated := 0
	for _, hr := range res.Hosts {
		totalUpdated += len(hr.Updated)
	}
	if off {
		say(cmd, "Lockdown lifted (%d %s updated).\n", totalUpdated, plural(totalUpdated, "sandbox", "sandboxes"))
		if len(res.Unreached) > 0 {
			say(cmd, "Could not reach %s; lockdown lift will apply at next contact.\n", strings.Join(res.Unreached, ", "))
		}
		return nil
	}
	say(cmd, "Lockdown active (%d %s updated).\n", totalUpdated, plural(totalUpdated, "sandbox", "sandboxes"))
	return nil
}

func confirmLockdownOff(cmd *cobra.Command, confirm string) error {
	if confirm != "" {
		if confirm != "lockdown" {
			return &client.UserError{
				Msg:  fmt.Sprintf("--confirm must be %q, got %q", "lockdown", confirm),
				Hint: brand.Name + " policy lockdown --off --confirm=lockdown",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		return nil
	}
	if !inputOn(cmd) {
		return &client.UserError{
			Msg:  "lifting a lockdown needs the word lockdown, and there is no terminal to type it",
			Hint: brand.Name + " policy lockdown --off --confirm=lockdown",
			Code: "lockdown_confirm",
			Kind: client.KindNeedsAnswer,
		}
	}
	ok, err := prompts(cmd).typedName(cmd.Context(), "Type lockdown to lift the lockdown, or press Enter to keep it:", "lockdown")
	if err != nil {
		return err
	}
	if !ok {
		return cancelled()
	}
	return nil
}

func drainPolicyOnContact(ctx context.Context, h client.Host, conn *client.Conn) error {
	_, _, err := client.DrainPendingPolicyForHost(ctx, h, conn, nil)
	return err
}

func finishPolicyApplyNoDiffs(cmd *cobra.Command, dryRun, yes, asJSON bool, unreached []string) error {
	if len(unreached) == 0 || dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyApplyResult{V: schema.Version, DryRun: dryRun, Changes: []schema.PolicyDiff{}, Unreached: unreached})
		}
		if len(unreached) > 0 {
			say(cmd, "No reachable running sandboxes differ from the current policy files. Could not reach: %s.\n", strings.Join(unreached, ", "))
		} else {
			say(cmd, "All running sandboxes match the current policy files.\n")
		}
		if dryRun {
			say(cmd, "Dry run: no changes sent.\n")
		}
		return nil
	}
	if !yes {
		names := strings.Join(unreached, ", ")
		ok, err := prompts(cmd).confirm(cmd.Context(), qPolicyApply, "Queue policy changes for unreachable hosts ("+names+")?", "a yes to queue policy changes for unreachable hosts")
		if err != nil {
			return err
		}
		if !ok {
			return cancelled()
		}
	}
	if err := storeOf(cmd).MarkPolicyPending(cmd.Context(), unreached, true, nil); err != nil {
		return &client.UserError{
			Msg:  "could not queue policy changes for unreachable hosts: " + err.Error(),
			Hint: fmt.Sprintf("Check permissions on %s, then run %s policy apply again.", storeOf(cmd).StateDir(), brand.Name),
			Code: "policy_pending_failed",
		}
	}
	if asJSON {
		return printJSONCmd(cmd, schema.PolicyApplyResult{V: schema.Version, Changes: []schema.PolicyDiff{}, Unreached: unreached})
	}
	say(cmd, "No reachable running sandboxes differ from the current policy files. Could not reach %s; will apply at next contact.\n", strings.Join(unreached, ", "))
	return nil
}
