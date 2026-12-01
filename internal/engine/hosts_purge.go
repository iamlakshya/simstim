package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// removePurge removes everything the tool put on prev (isolation spec 14.12,
// cli-spec 11.3): confirm, host.purge, root-step undo, agent logins, baseline
// diff, SSH key reminder, rotate-secrets list, optional destroy, and forget.
func (e *Engine) removePurge(ctx context.Context, prev client.Host, req RemoveHostRequest, obs Observer) (RemoveHostResult, error) {
	rec, hasRec, recErr := e.store.LoadRemovalRecord(prev.Name)
	if recErr != nil {
		return RemoveHostResult{}, &Error{
			Code:    "removal_record_unreadable",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("could not read removal record for %s: %v", prev.Name, recErr),
			Try: Try{Text: fmt.Sprintf("Inspect or remove %s, then run `%s host rm %s --purge` again.",
				e.store.AbbrevPath(e.store.RemovalRecordPath(prev.Name)), brand.Name, client.ShellQuote(prev.Name))},
			Err: recErr,
		}
	}
	if !hasRec {
		rec = client.RemovalRecord{Host: prev.Name}
	}

	skipHostPurge, helperGone, liveSessions, err := e.preflightPurge(ctx, prev, req.Force, rec.PurgeHostDone)
	if err != nil {
		return RemoveHostResult{}, err
	}

	// Step 1: confirm with the typed host name (or --confirm <host>).
	skipHostPurge, helperGone, rechecked, err := e.confirmHostPurge(ctx, prev, req, len(liveSessions), skipHostPurge, helperGone, obs)
	if err != nil {
		return RemoveHostResult{}, err
	}
	if len(rechecked) > 0 {
		liveSessions = rechecked
	}

	// Compute the rotate list before step 2 stops sessions and step 8 forgets the host.
	rotate := e.rotateSecrets(prev, liveSessions)

	res := RemoveHostResult{
		Host:          prev.Name,
		HostEntry:     prev,
		Purged:        true,
		RotateSecrets: slices.Clone(rotate),
	}

	// Step 2: purge on the host. Never installs a helper (WithoutInstall).
	helperGone, err = e.runHostPurgeStep(ctx, prev, req, &rec, &res, skipHostPurge, helperGone, obs)
	if err != nil {
		return res, err
	}

	// Obtain transport once for client-side steps 3-5 (never wakes or installs).
	getTransport := newPurgeTransport(ctx, prev, req.Interactive)

	// Step 3: undo recorded root steps (if any).
	if !rec.PurgeRootDone {
		if err := e.purgeRootStep(ctx, prev, req, getTransport, &res, obs); err != nil {
			return res, err
		}
		rec.PurgeRootDone = true
		rec.UpdatedAt = e.Now().UTC()
		if serr := e.store.SaveRemovalRecord(rec); serr != nil {
			return res, removalCheckpointError(e.store, prev.Name, "completed root-step undo on "+prev.Name, serr)
		}
	}

	// Step 4: agent logins.
	if err := e.runPurgeLoginsStep(ctx, prev, req, &rec, helperGone, getTransport, &res, obs); err != nil {
		return res, err
	}

	// Step 5: compare home folder against baseline.json.
	e.purgeBaselineCheck(ctx, prev, getTransport, &res, obs)

	// Step 6: remind that SSH key stays.
	if prev.SSH != "" {
		obs.Step(Step{
			ID:      "host.rm.purge.ssh_key",
			State:   StepDone,
			Message: fmt.Sprintf("Your SSH key stays in ~/.ssh/authorized_keys on %s. %s did not add it, so it does not remove it.", prev.Name, brand.Name),
		})
	}

	// Steps 7-8: optionally destroy a created machine, then forget the host.
	return e.finishPurge(ctx, prev, req, liveSessions, rotate, res, obs)
}

func (e *Engine) preflightPurge(ctx context.Context, prev client.Host, force, alreadyDone bool) (skipHostPurge, helperGone bool, sessions []client.Session, err error) {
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

func (e *Engine) confirmHostPurge(ctx context.Context, prev client.Host, req RemoveHostRequest, totalSessions int, skipHostPurge, helperGone bool, obs Observer) (bool, bool, []client.Session, error) {
	if req.Confirm != "" {
		return skipHostPurge, helperGone, nil, nil
	}
	promptText := fmt.Sprintf("Type %s to remove everything %s put on it, or press Enter to keep it:", prev.Name, brand.Name)
	if totalSessions > 0 {
		promptText = fmt.Sprintf("This stops %s. Type %s to remove everything %s put on it, or press Enter to keep it:",
			purgePlural(totalSessions, "session", "sessions"), prev.Name, brand.Name)
	}
	qh := client.ShellQuote(prev.Name)
	retryArgs := []string{qh, "--purge"}
	if req.Destroy {
		retryArgs = append(retryArgs, "--destroy")
	}
	if req.Force {
		retryArgs = append(retryArgs, "--force")
	}
	retryArgs = append(retryArgs, "--confirm", qh)
	ans, err := obs.Ask(ctx, Question{
		Prompt: PromptHostRmPurge,
		Text:   promptText,
		Need:   "the typed host name to purge " + prev.Name,
		Target: prev.Name,
		Retry:  Try{Action: "host rm", Args: retryArgs},
	})
	if err != nil {
		return false, false, nil, err
	}
	if !ans.Confirmed {
		return false, false, nil, cancelledError(context.Canceled)
	}
	if ctx.Err() != nil {
		return false, false, nil, cancelledError(ctx.Err())
	}
	cur, err := e.store.FindHost(prev.Name)
	if err != nil || !client.HostsEqual(prev, cur) {
		return false, false, nil, &Error{
			Code:    "host_changed",
			Kind:    client.KindFailed,
			Message: prev.Name + " changed while waiting for confirmation, so nothing was purged",
			Try:     Try{Action: "host show", Args: []string{client.ShellQuote(prev.Name)}},
		}
	}
	if !skipHostPurge && !req.Force {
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

func (e *Engine) runHostPurgeStep(ctx context.Context, prev client.Host, req RemoveHostRequest, rec *client.RemovalRecord, res *RemoveHostResult, skipHostPurge, helperGone bool, obs Observer) (bool, error) {
	if skipHostPurge {
		if helperGone {
			obs.Step(Step{
				ID:      "host.rm.purge.helper_gone",
				State:   StepSkipped,
				Message: fmt.Sprintf("The %s helper is already gone on %s; skipping host purge and continuing.", brand.Name, prev.Name),
			})
		} else {
			obs.Step(Step{
				ID:      "host.rm.purge.already_done",
				State:   StepSkipped,
				Message: fmt.Sprintf("An earlier run already purged %s; continuing.", prev.Name),
			})
		}
		res.HelperGone = helperGone
		res.Removed = slices.Clone(rec.PurgeRemoved)
		return helperGone, nil
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(pctx)), prev, req.Interactive)
	if err != nil {
		if isHelperMissingErr(err) {
			obs.Step(Step{
				ID:      "host.rm.purge.helper_gone",
				State:   StepSkipped,
				Message: fmt.Sprintf("The %s helper is already gone on %s; skipping host purge and continuing.", brand.Name, prev.Name),
			})
			res.HelperGone = true
			return true, nil
		}
		return false, FromError(err)
	}
	pRes, perr := conn.Purge(pctx, api.PurgeArgs{Force: req.Force})
	conn.Close()
	if perr != nil {
		return false, FromError(refinePurgeError(prev.Name, perr))
	}
	emitPurgeReportSteps(obs, prev.Name, pRes)
	res.RemovedSessions = slices.Clone(pRes.RemovedSessions)
	res.Removed = slices.Clone(pRes.Removed)
	res.Kept = slices.Clone(pRes.Kept)
	res.Warnings = slices.Clone(pRes.Warnings)
	rec.PurgeHostDone = true
	rec.PurgeLoginFiles = pRes.LoginFiles
	rec.PurgeRemoved = pRes.Removed
	rec.UpdatedAt = e.Now().UTC()
	if serr := e.store.SaveRemovalRecord(*rec); serr != nil {
		return false, removalCheckpointError(e.store, prev.Name, "purged "+prev.Name+" on the host", serr)
	}
	return false, nil
}

func removalCheckpointError(st *client.Store, hostName, completed string, err error) *Error {
	return &Error{
		Code:    "removal_checkpoint_failed",
		Kind:    client.KindFailed,
		Message: fmt.Sprintf("%s, but could not save removal checkpoint: %v", completed, err),
		Try: Try{Text: fmt.Sprintf("Fix write access to %s, then run `%s host rm %s --purge` again.",
			st.AbbrevPath(st.HostStateDir(hostName)), brand.Name, client.ShellQuote(hostName))},
		Err: err,
	}
}

func emitPurgeReportSteps(obs Observer, hostName string, res api.PurgeResult) {
	if len(res.RemovedSessions) > 0 {
		obs.Step(Step{
			ID:    "host.rm.purge.sessions",
			State: StepDone,
			Message: fmt.Sprintf("Stopped and removed %s on %s: %s.",
				purgePlural(len(res.RemovedSessions), "session", "sessions"),
				hostName, strings.Join(res.RemovedSessions, ", ")),
		})
	}
	if len(res.Removed) > 0 {
		clean := make([]string, len(res.Removed))
		for i, item := range res.Removed {
			clean[i] = api.CleanText(item, 200)
		}
		obs.Step(Step{
			ID:      "host.rm.purge.removed",
			State:   StepDone,
			Message: fmt.Sprintf("Removed on %s: %s.", hostName, strings.Join(clean, ", ")),
		})
	}
	for _, item := range res.Kept {
		obs.Step(Step{
			ID:      "host.rm.purge.kept",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not remove on %s: %s.", hostName, api.CleanText(item, 200)),
		})
	}
	for _, warn := range res.Warnings {
		obs.Step(Step{
			ID:      "host.rm.purge.warning",
			State:   StepWarn,
			Message: fmt.Sprintf("Note on %s: %s.", hostName, api.CleanText(warn, 200)),
		})
	}
	obs.Step(Step{
		ID:      "host.rm.purge.wipe_note",
		State:   StepDone,
		Message: "Wipe is best effort: deleted files can stay on SSDs and copy-on-write file systems.",
	})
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
			return nil, FromError(err)
		}
		tr = got
		return tr, nil
	}
}

func (e *Engine) finishPurge(ctx context.Context, prev client.Host, req RemoveHostRequest, liveSessions []client.Session, rotate []string, res RemoveHostResult, obs Observer) (RemoveHostResult, error) {
	if req.Destroy && prev.Machine != nil {
		lc, err := e.openMachineForHost(ctx, prev)
		if err != nil {
			return RemoveHostResult{}, err
		}
		return e.destroyAndForget(ctx, prev, lc, liveSessions, res, obs)
	}
	if err := e.store.ForgetHostIfUnchanged(ctx, prev); err != nil {
		return RemoveHostResult{}, FromError(err)
	}
	res.Host = prev.Name
	res.HostEntry = prev
	res.Action = "purged"
	res.Forgot = true
	res.Purged = true
	res.MachineKept = prev.Machine != nil
	if prev.Machine != nil {
		res.Provider = prev.Machine.Provider
		res.MachineID = prev.Machine.ID
	}
	res.RotateSecrets = slices.Clone(rotate)
	return res, nil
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
		return purgeInspection{}, false, FromError(err)
	}
	defer conn.Close()
	sessions, err := conn.Sessions(sctx)
	if err != nil {
		if force {
			return purgeInspection{}, false, nil
		}
		return purgeInspection{}, false, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("cannot list sessions on %s (%v), so a session may be working", h.Name, err),
			Try:     Try{Action: "host rm", Args: []string{client.ShellQuote(h.Name), "--purge", "--force"}},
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
		return purgeInspection{}, false, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("%d session(s) on %s are working: %s", len(working), h.Name, strings.Join(working, ", ")),
			Try:     Try{Action: "host rm", Args: []string{client.ShellQuote(h.Name), "--purge", "--force"}},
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
