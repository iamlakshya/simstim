package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// rmPurge removes everything the tool put on prev (isolation spec 14.12,
// cli-spec 11.3): confirm, host.purge, root-step undo, agent logins, baseline
// diff, SSH key reminder, rotate-secrets notice, optional destroy, and forget.
func rmPurge(ctx context.Context, p *prompter, prev client.Host, opts hostRmOptions) error {
	rec, hasRec, _ := client.LoadRemovalRecord(prev.Name)
	if !hasRec {
		rec = client.RemovalRecord{Host: prev.Name}
	}

	skipHostPurge, helperGone, liveSessions, err := preflightPurge(ctx, prev, opts.force, rec.PurgeHostDone)
	if err != nil {
		return err
	}

	// Step 1: confirm with the typed host name (or --confirm <host>).
	skipHostPurge, helperGone, rechecked, err := confirmHostPurge(ctx, p, prev, opts, len(liveSessions), skipHostPurge, helperGone)
	if err != nil {
		return err
	}
	if len(rechecked) > 0 {
		liveSessions = rechecked
	}

	// Compute the rotate list before step 2 stops sessions and step 8 forgets the host.
	rotate := rotateSecretsForRm(prev, liveSessions)

	// Step 2: purge on the host. Never installs a helper (WithoutInstall).
	helperGone, err = runHostPurgeStep(ctx, p, prev, opts, &rec, skipHostPurge, helperGone)
	if err != nil {
		return err
	}

	// Obtain transport once for client-side steps 3–5 (never wakes or installs).
	getTransport := newPurgeTransport(ctx, prev, p.on)

	// Step 3: undo recorded root steps (if any).
	if !rec.PurgeRootDone {
		if err := purgeRootStep(ctx, p, prev, opts.rootStep, getTransport); err != nil {
			return err
		}
		rec.PurgeRootDone = true
		rec.UpdatedAt = time.Now().UTC()
		_ = client.SaveRemovalRecord(rec)
	}

	// Step 4: agent logins.
	if err := runPurgeLoginsStep(ctx, p, prev, opts, &rec, helperGone, getTransport); err != nil {
		return err
	}

	// Step 5: compare home folder against baseline.json.
	purgeBaselineCheck(ctx, p.out, prev, getTransport)

	// Step 6: remind that SSH key stays.
	if prev.SSH != "" {
		fmt.Fprintf(p.out, "Your SSH key stays in ~/.ssh/authorized_keys on %s. %s did not add it, so it does not remove it.\n", prev.Name, brand.Name)
	}

	// Steps 7–8: list secrets to rotate, optionally destroy a created machine,
	// then forget the host.
	return finishPurge(ctx, p, prev, opts, liveSessions, rotate)
}

func preflightPurge(ctx context.Context, prev client.Host, force, alreadyDone bool) (skipHostPurge, helperGone bool, sessions []client.Session, err error) {
	if alreadyDone {
		return true, false, nil, nil
	}
	insp, gone, err := inspectHostForPurge(ctx, prev, force)
	if err != nil {
		return false, false, nil, err
	}
	if gone {
		return true, true, nil, nil
	}
	return false, false, insp.sessions, nil
}

func confirmHostPurge(ctx context.Context, p *prompter, prev client.Host, opts hostRmOptions, totalSessions int, skipHostPurge, helperGone bool) (bool, bool, []client.Session, error) {
	if opts.confirm != "" {
		return skipHostPurge, helperGone, nil, nil
	}
	if !p.on {
		return false, false, nil, p.needs(qHostRmPurge, "the typed host name to purge "+prev.Name, "--confirm", prev.Name)
	}
	promptText := fmt.Sprintf("Type %s to remove everything %s put on it, or press Enter to keep it:", prev.Name, brand.Name)
	if totalSessions > 0 {
		promptText = fmt.Sprintf("This stops %s. Type %s to remove everything %s put on it, or press Enter to keep it:",
			purgePlural(totalSessions, "session", "sessions"), prev.Name, brand.Name)
	}
	ok, err := p.typedName(promptText, prev.Name)
	if err != nil {
		return false, false, nil, err
	}
	if !ok {
		return false, false, nil, p.cancel()
	}
	if stopped(ctx) {
		return false, false, nil, errInterrupted
	}
	cur, err := client.FindHost(prev.Name)
	if err != nil || !client.HostsEqual(prev, cur) {
		return false, false, nil, &client.UserError{
			Msg:  prev.Name + " changed while waiting for confirmation, so nothing was purged",
			Hint: brand.Name + " host show " + client.ShellQuote(prev.Name),
			Code: "host_changed",
		}
	}
	if !skipHostPurge && !opts.force {
		insp, gone, err := inspectHostForPurge(ctx, prev, false)
		if err != nil {
			return false, false, nil, err
		}
		if gone {
			return true, true, nil, nil
		}
		return skipHostPurge, helperGone, insp.sessions, nil
	}
	return skipHostPurge, helperGone, nil, nil
}

func runHostPurgeStep(ctx context.Context, p *prompter, prev client.Host, opts hostRmOptions, rec *client.RemovalRecord, skipHostPurge, helperGone bool) (bool, error) {
	if skipHostPurge {
		if helperGone {
			fmt.Fprintf(p.out, "The %s helper is already gone on %s; skipping host purge and continuing.\n", brand.Name, prev.Name)
		} else {
			fmt.Fprintf(p.out, "An earlier run already purged %s; continuing.\n", prev.Name)
		}
		return helperGone, nil
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(pctx)), prev, p.on)
	if err != nil {
		if isHelperMissingErr(err) {
			fmt.Fprintf(p.out, "The %s helper is already gone on %s; skipping host purge and continuing.\n", brand.Name, prev.Name)
			return true, nil
		}
		return false, err
	}
	res, perr := conn.Purge(pctx, api.PurgeArgs{Force: opts.force})
	conn.Close()
	if perr != nil {
		return false, refinePurgeError(prev.Name, perr)
	}
	printPurgeReport(p.out, prev.Name, res)
	rec.PurgeHostDone = true
	rec.PurgeLoginFiles = res.LoginFiles
	rec.PurgeRemoved = res.Removed
	rec.UpdatedAt = time.Now().UTC()
	_ = client.SaveRemovalRecord(*rec)
	return false, nil
}

func newPurgeTransport(ctx context.Context, prev client.Host, interactive bool) func() (client.Transport, error) {
	var tr client.Transport
	return func() (client.Transport, error) {
		if tr != nil {
			return tr, nil
		}
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		got, err := client.HostTransport(client.WithoutWake(tctx), prev, interactive)
		if err != nil {
			return nil, err
		}
		tr = got
		return tr, nil
	}
}

func runPurgeLoginsStep(ctx context.Context, p *prompter, prev client.Host, opts hostRmOptions, rec *client.RemovalRecord, helperGone bool, getTransport func() (client.Transport, error)) error {
	if rec.PurgeLoginsDone {
		return nil
	}
	loginFiles := rec.PurgeLoginFiles
	if helperGone && len(loginFiles) == 0 {
		if t, err := getTransport(); err == nil {
			lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			probed, perr := client.ProbeAgentLoginFiles(lctx, t)
			cancel()
			if perr == nil {
				loginFiles = probed
			}
		}
	}
	if err := purgeAgentLogins(ctx, p, prev, loginFiles, opts.deleteLogins, getTransport); err != nil {
		return err
	}
	rec.PurgeLoginsDone = true
	rec.UpdatedAt = time.Now().UTC()
	_ = client.SaveRemovalRecord(*rec)
	return nil
}

func finishPurge(ctx context.Context, p *prompter, prev client.Host, opts hostRmOptions, liveSessions []client.Session, rotate []string) error {
	if opts.destroy && prev.Machine != nil {
		lc, err := client.OpenMachine(prev)
		if err != nil {
			return err
		}
		return destroyAndForget(ctx, p, prev, lc, liveSessions)
	}
	printRotateSecrets(p.out, prev.Name, rotate)
	if err := client.ForgetHostIfUnchanged(ctx, prev); err != nil {
		return err
	}
	fmt.Fprintf(p.out, "Purged and forgot %s.\n", prev.Name)
	return nil
}

type purgeInspection struct {
	total    int
	working  []string
	sessions []client.Session
}

func inspectHostForPurge(ctx context.Context, h client.Host, force bool) (insp purgeInspection, helperGone bool, err error) {
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(sctx)), h, false)
	if err != nil {
		if isHelperMissingErr(err) {
			return purgeInspection{}, true, nil
		}
		return purgeInspection{}, false, err
	}
	defer conn.Close()
	sessions, err := conn.Sessions(sctx)
	if err != nil {
		if force {
			return purgeInspection{}, false, nil
		}
		return purgeInspection{}, false, &client.UserError{
			Msg:  fmt.Sprintf("cannot list sessions on %s (%v), so a session may be working", h.Name, err),
			Hint: fmt.Sprintf("%s host rm %s --purge --force", brand.Name, client.ShellQuote(h.Name)),
			Code: "sessions_working",
		}
	}
	var working []string
	for _, s := range sessions {
		if s.Alive && (s.State == api.StateWorking || s.State == api.StateStarting) {
			working = append(working, api.CleanText(s.Name, 200))
		}
	}
	sort.Strings(working)
	if len(working) > 0 && !force {
		return purgeInspection{}, false, &client.UserError{
			Msg:  fmt.Sprintf("%d session(s) on %s are working: %s", len(working), h.Name, strings.Join(working, ", ")),
			Hint: fmt.Sprintf("%s host rm %s --purge --force", brand.Name, client.ShellQuote(h.Name)),
			Code: "sessions_working",
		}
	}
	return purgeInspection{total: len(sessions), working: working, sessions: sessions}, false, nil
}

func isHelperMissingErr(err error) bool {
	var ue *client.UserError
	return errors.As(err, &ue) && ue.Code == "helper_missing"
}

func refinePurgeError(hostName string, err error) error {
	var ue *client.UserError
	if errors.As(err, &ue) && ue.Code == "unsaved" {
		ue.Hint = strings.ReplaceAll(ue.Hint, "<host>", client.ShellQuote(hostName))
	}
	return err
}

func printPurgeReport(w io.Writer, hostName string, res api.PurgeResult) {
	if len(res.RemovedSessions) > 0 {
		fmt.Fprintf(w, "Stopped and removed %s on %s: %s.\n",
			purgePlural(len(res.RemovedSessions), "session", "sessions"),
			hostName, strings.Join(res.RemovedSessions, ", "))
	}
	if len(res.Removed) > 0 {
		clean := make([]string, len(res.Removed))
		for i, item := range res.Removed {
			clean[i] = api.CleanText(item, 200)
		}
		fmt.Fprintf(w, "Removed on %s: %s.\n", hostName, strings.Join(clean, ", "))
	}
	for _, item := range res.Kept {
		fmt.Fprintf(w, "Could not remove on %s: %s.\n", hostName, api.CleanText(item, 200))
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "Note on %s: %s.\n", hostName, api.CleanText(warn, 200))
	}
	fmt.Fprintln(w, "Wipe is best effort: deleted files can stay on SSDs and copy-on-write file systems.")
}

func purgeRootStep(ctx context.Context, p *prompter, h client.Host, rawMode string, getTransport func() (client.Transport, error)) error {
	rs, ok, err := client.LoadRootSteps(h.Name)
	if err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("could not read recorded root steps for %s: %v", h.Name, err),
			Hint: fmt.Sprintf("Inspect or remove the host state for %s, then retry `%s host rm %s --purge`.", h.Name, brand.Name, client.ShellQuote(h.Name)),
			Code: "root_steps_unreadable",
		}
	}
	if !ok {
		return nil
	}
	script := client.RootUndoScript(rs)
	if script == "" {
		return nil
	}
	untrusted := !h.Trusted || client.IsSharedHost(h)
	mode, err := resolveRootStepMode(p, h, rs, script, rawMode, untrusted)
	if err != nil {
		return err
	}
	switch mode {
	case "skip":
		fmt.Fprintf(p.out, "Skipped root undo on %s. Its root changes stay in place.\n", h.Name)
		return nil
	case "print":
		return writeRootUndoFile(p.out, h.Name, script)
	case "run":
		return runRootUndo(ctx, p, h, script, untrusted, getTransport)
	default:
		return nil
	}
}

func resolveRootStepMode(p *prompter, h client.Host, rs client.RootStepRecord, script, rawMode string, untrusted bool) (string, error) {
	if mode := strings.ToLower(strings.TrimSpace(rawMode)); mode != "" {
		return mode, nil
	}
	switch {
	case untrusted:
		return "print", nil
	case !p.on:
		return "", p.needs(qHostRmRootStep, "how to undo recorded root steps on "+h.Name, "--root-step", "run")
	default:
		sha := client.ScriptSHA256(script)
		fmt.Fprintf(p.out, "\nRecorded root steps on %s (%s), undo SHA-256 %s:\n%s\n",
			h.Name, strings.Join(rs.Steps, ", "), sha[:12], script)
		yes, err := p.confirm(qHostRmRootStep, "Run this root undo script with sudo on "+h.Name+"?", "a yes to run the root undo step on "+h.Name)
		if err != nil {
			return "", err
		}
		if yes {
			return "run", nil
		}
		return "print", nil
	}
}

func writeRootUndoFile(w io.Writer, hostName, script string) error {
	dir, err := os.Getwd()
	if err != nil {
		dir = os.TempDir()
	}
	path, sha, err := client.WriteRootUndoScript(dir, hostName, script)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Wrote root undo script to %s (SHA-256 %s).\n  Run on %s: sudo sh %s\n", path, sha[:12], hostName, client.ShellQuote(path))
	return nil
}

func runRootUndo(ctx context.Context, p *prompter, h client.Host, script string, untrusted bool, getTransport func() (client.Transport, error)) error {
	if untrusted {
		if !p.on {
			return &client.UserError{
				Msg:  h.Name + " is untrusted, so its owner runs the root step",
				Hint: fmt.Sprintf("%s host rm %s --purge --root-step print", brand.Name, client.ShellQuote(h.Name)),
				Code: "root_step_refused",
				Kind: client.KindRefused,
			}
		}
		ok, err := p.typedName(fmt.Sprintf("%s is untrusted. Type %s to run the root undo script with sudo, or press Enter to keep it:", h.Name, h.Name), h.Name)
		if err != nil {
			return err
		}
		if !ok {
			return p.cancel()
		}
	}
	t, err := getTransport()
	if err != nil {
		return err
	}
	sha := client.ScriptSHA256(script)
	fmt.Fprintf(p.out, "Running root undo script on %s (SHA-256 %s)…\n", h.Name, sha[:12])
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := client.RunRootScript(rctx, h, t, script, p.on); err != nil {
		return err
	}
	fmt.Fprintf(p.out, "Undid recorded root steps on %s.\n", h.Name)
	return nil
}

func purgeAgentLogins(ctx context.Context, p *prompter, h client.Host, rawFiles []string, deleteFlag bool, getTransport func() (client.Transport, error)) error {
	if len(rawFiles) == 0 {
		return nil
	}
	files, err := client.ValidateAgentLoginFiles(rawFiles)
	if err != nil {
		// Ignore unrecognised entries from a remote host rather than failing or deleting them.
		var safe []string
		allowed := map[string]bool{}
		for _, a := range client.AllowedAgentLoginFiles() {
			allowed[a] = true
		}
		for _, f := range rawFiles {
			if allowed[f] {
				safe = append(safe, f)
			}
		}
		files = safe
	}
	if len(files) == 0 {
		return nil
	}
	fmt.Fprintf(p.out, "Agent logins on %s: %s\n", h.Name, strings.Join(files, ", "))
	doDelete := deleteFlag
	if !doDelete {
		if !p.on {
			fmt.Fprintf(p.out, "Input is off, so agent logins stay on %s. Pass --delete-logins to remove them.\n", h.Name)
			return nil
		}
		if client.IsSharedHost(h) {
			fmt.Fprintf(p.out, "%s is shared, so its owner can read these logins.\n", h.Name)
		}
		ok, err := p.confirm(qHostRmDeleteLogins, fmt.Sprintf("Delete these logins on %s?", h.Name), "a yes to delete agent logins on "+h.Name)
		if err != nil {
			return err
		}
		doDelete = ok
	}
	if !doDelete {
		fmt.Fprintf(p.out, "Kept agent logins on %s.\n", h.Name)
		return nil
	}
	t, err := getTransport()
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.DeleteAgentLoginFiles(dctx, t, files); err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("could not delete agent logins on %s: %v", h.Name, err),
			Hint: fmt.Sprintf("Remove %s on %s yourself, then run `%s host rm %s --purge` again.", strings.Join(files, ", "), h.Name, brand.Name, client.ShellQuote(h.Name)),
			Code: "purge_logins_failed",
		}
	}
	fmt.Fprintf(p.out, "Deleted agent logins on %s: %s.\n", h.Name, strings.Join(files, ", "))
	return nil
}

func purgeBaselineCheck(ctx context.Context, w io.Writer, h client.Host, getTransport func() (client.Transport, error)) {
	before, ok, err := client.LoadBaseline(h.Name)
	if err != nil || !ok {
		return
	}
	t, err := getTransport()
	if err != nil {
		fmt.Fprintf(w, "Could not check home changes on %s: %v.\n", h.Name, err)
		return
	}
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	after, err := client.CaptureBaseline(bctx, t)
	if err != nil {
		fmt.Fprintf(w, "Could not check home changes on %s: %v.\n", h.Name, err)
		return
	}
	changed := client.DiffBaseline(before, after, nil)
	if len(changed) > 0 {
		fmt.Fprintf(w, "Changed since you added %s: %s.\n", h.Name, strings.Join(changed, ", "))
		return
	}
	fmt.Fprintf(w, "No unexplained changes in startup files, systemd user units or crontab since you added %s.\n", h.Name)
}
