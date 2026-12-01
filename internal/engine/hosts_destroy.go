package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func (e *Engine) removeInteractiveCreated(ctx context.Context, prev client.Host, lc client.Lifecycle, obs Observer) (RemoveHostResult, error) {
	insp := e.inspectMachine(ctx, prev, lc)
	obs.Step(Step{
		ID:      "host.rm.inspect",
		State:   StepRunning,
		Message: describeCreatedMachine(prev, insp),
	})
	q := client.ShellQuote(prev.Name)
	ans, err := obs.Ask(ctx, Question{
		Prompt: PromptHostRmDestroy,
		Text:   fmt.Sprintf("Type %s to delete the machine too, or press Enter to keep it:", prev.Name),
		Need:   fmt.Sprintf("the typed host name to delete the %s machine %s", prev.Machine.Provider, prev.Machine.ID),
		Target: prev.Name,
		Retry:  Try{Action: "host rm", Args: []string{q, "--destroy", "--confirm", q}},
	})
	if err != nil {
		return RemoveHostResult{}, err
	}
	if !ans.Confirmed {
		return e.forgetLocked(ctx, prev, insp.sessions)
	}
	if ctx.Err() != nil {
		return RemoveHostResult{}, cancelledError(ctx.Err())
	}
	liveSessions, err := e.recheckBeforeDestroy(ctx, prev, lc, false, false)
	if err != nil {
		return RemoveHostResult{}, err
	}
	if len(liveSessions) == 0 {
		liveSessions = insp.sessions
	}
	return e.destroyAndForget(ctx, prev, lc, liveSessions, RemoveHostResult{}, obs)
}

func describeCreatedMachine(prev client.Host, insp machineInspection) string {
	m := prev.Machine
	desc := fmt.Sprintf("%s was made by `host create`: the %s machine %s.", prev.Name, m.Provider, m.ID)
	switch {
	case insp.statusErr != nil:
		desc += " Could not check its state."
	case insp.status == client.MachineMissing:
		desc += " The machine is already gone."
	case insp.status != client.MachineRunning:
		desc += fmt.Sprintf(" It is %s.", insp.status)
	case insp.sessionsErr != nil:
		desc += " Could not check its sessions."
	case insp.total == 1:
		desc += " It holds 1 session."
	default:
		desc += fmt.Sprintf(" It holds %d sessions.", insp.total)
	}
	return desc
}

func (e *Engine) removeDestroyCreated(ctx context.Context, prev client.Host, lc client.Lifecycle, req RemoveHostRequest, obs Observer) (RemoveHostResult, error) {
	var liveSessions []client.Session
	if !req.Force {
		var err error
		liveSessions, err = e.refuseIfWorking(ctx, prev, lc, req.ViaDestroy)
		if err != nil {
			return RemoveHostResult{}, err
		}
	}
	if req.Confirm == "" {
		what := fmt.Sprintf("the %s machine %s", prev.Machine.Provider, prev.Machine.ID)
		qh := client.ShellQuote(prev.Name)
		args := []string{qh, "--destroy"}
		if req.Force {
			args = append(args, "--force")
		}
		args = append(args, "--confirm", qh)
		q := Question{
			Prompt: PromptHostRmDestroy,
			Text:   fmt.Sprintf("Type %s to delete the machine, or press Enter to keep it:", prev.Name),
			Need:   "the typed host name to delete " + what,
			Target: prev.Name,
			Retry:  Try{Action: "host rm", Args: args},
		}
		if req.ViaDestroy {
			dArgs := []string{qh}
			if req.Force {
				dArgs = append(dArgs, "--force")
			}
			dArgs = append(dArgs, "-y")
			q.Prompt = PromptDestroy
			q.Need = "a yes to delete " + what
			q.Retry = Try{Action: "host destroy", Args: dArgs}
		}
		ans, err := obs.Ask(ctx, q)
		if err != nil {
			return RemoveHostResult{}, err
		}
		if !ans.Confirmed {
			return RemoveHostResult{}, cancelledError(context.Canceled)
		}
		if ctx.Err() != nil {
			return RemoveHostResult{}, cancelledError(ctx.Err())
		}
		rechecked, err := e.recheckBeforeDestroy(ctx, prev, lc, req.Force, req.ViaDestroy)
		if err != nil {
			return RemoveHostResult{}, err
		}
		if len(rechecked) > 0 {
			liveSessions = rechecked
		}
	}
	return e.destroyAndForget(ctx, prev, lc, liveSessions, RemoveHostResult{}, obs)
}

func (e *Engine) recheckBeforeDestroy(ctx context.Context, prev client.Host, lc client.Lifecycle, force, viaDestroy bool) ([]client.Session, error) {
	cur, err := e.store.FindHost(prev.Name)
	if err != nil || !sameMachine(prev, cur) {
		return nil, &Error{
			Code:    "host_changed",
			Kind:    client.KindFailed,
			Message: prev.Name + " changed while waiting for confirmation, so nothing was deleted",
			Try:     Try{Action: "host show", Args: []string{client.ShellQuote(prev.Name)}},
		}
	}
	if !force {
		return e.refuseIfWorking(ctx, prev, lc, viaDestroy)
	}
	return nil, nil
}

func (e *Engine) destroyAndForget(ctx context.Context, h client.Host, lc client.Lifecycle, liveSessions []client.Session, base RemoveHostResult, obs Observer) (RemoveHostResult, error) {
	m := h.Machine
	what := fmt.Sprintf("the %s machine %s", m.Provider, m.ID)
	rotate := e.rotateSecrets(h, liveSessions)

	rec, hasRec, recErr := e.store.LoadRemovalRecord(h.Name)
	if recErr != nil {
		msg := fmt.Sprintf("could not read removal record for %s: %v", h.Name, recErr)
		if base.Purged {
			msg = fmt.Sprintf("purged %s, but could not read removal record before destroying %s: %v", h.Name, what, recErr)
		}
		return base, &Error{
			Code:    "removal_record_unreadable",
			Kind:    client.KindFailed,
			Message: msg,
			Try: Try{Text: fmt.Sprintf("Inspect or remove %s, then run `%s host rm %s --destroy` again.",
				e.store.AbbrevPath(e.store.RemovalRecordPath(h.Name)), brand.Name, client.ShellQuote(h.Name))},
			Err: recErr,
		}
	}
	sctx, scancel := context.WithTimeout(ctx, 30*time.Second)
	st, stErr := lc.Status(sctx)
	scancel()

	alreadyGone := stErr == nil && st == client.MachineMissing
	if !alreadyGone {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := lc.Destroy(dctx)
		cancel()
		if err != nil {
			return base, FromError(err)
		}
		if serr := e.store.SaveRemovalRecord(client.RemovalRecord{
			Host:           h.Name,
			Provider:       m.Provider,
			MachineID:      m.ID,
			MachineCreated: m.Created,
			Destroyed:      true,
			UpdatedAt:      e.Now().UTC(),
		}); serr != nil {
			partial := base
			partial.Host = h.Name
			partial.HostEntry = h
			partial.Destroyed = true
			partial.Provider = m.Provider
			partial.MachineID = m.ID
			partial.RotateSecrets = slices.Clone(rotate)
			return partial, &Error{
				Code:    "removal_checkpoint_failed",
				Kind:    client.KindFailed,
				Message: fmt.Sprintf("deleted %s, but could not save removal checkpoint: %v", what, serr),
				Try: Try{Text: fmt.Sprintf("Fix write access to %s, then run `%s host rm %s --destroy` to finish forgetting the host.",
					e.store.AbbrevPath(e.store.HostStateDir(h.Name)), brand.Name, client.ShellQuote(h.Name))},
				Err: serr,
			}
		}
	} else if hasRec && rec.Destroyed && rec.Provider == m.Provider && rec.MachineID == m.ID && rec.MachineCreated == m.Created {
		obs.Step(Step{
			ID:      "host.rm.already_destroyed",
			State:   StepSkipped,
			Message: fmt.Sprintf("An earlier run already deleted %s.", what),
		})
	}

	(&client.SSH{Host: h, Store: e.store}).ExitMaster(context.WithoutCancel(ctx))
	if err := e.store.ForgetHost(ctx, h.Name); err != nil {
		return RemoveHostResult{}, FromError(err)
	}

	res := base
	res.Host = h.Name
	res.HostEntry = h
	if res.Purged {
		res.Action = "purged_and_destroyed"
	} else {
		res.Action = "destroyed"
	}
	res.Forgot = true
	res.Destroyed = !alreadyGone
	res.AlreadyGone = alreadyGone
	res.Provider = m.Provider
	res.MachineID = m.ID
	res.RotateSecrets = slices.Clone(rotate)
	return res, nil
}

type machineInspection struct {
	status      string
	statusErr   error
	total       int
	working     []string
	sessions    []client.Session
	sessionsErr error
}

// inspectMachine asks the provider for h's status and, when running, lists its
// sessions without waking, installing or pruning a helper (cli-spec 11.3, rule 9).
func (e *Engine) inspectMachine(ctx context.Context, h client.Host, lc client.Lifecycle) machineInspection {
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	st, err := lc.Status(sctx)
	if err != nil {
		return machineInspection{statusErr: err}
	}
	if st != client.MachineRunning {
		return machineInspection{status: st}
	}
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(sctx)), h, false)
	if err != nil {
		return machineInspection{status: st, sessionsErr: err}
	}
	defer conn.Close()
	sessions, err := conn.Sessions(sctx)
	if err != nil {
		return machineInspection{status: st, sessionsErr: err}
	}
	var working []string
	for _, s := range sessions {
		if s.Alive && (s.State == api.StateWorking || s.State == api.StateStarting) {
			working = append(working, api.CleanText(s.Name, 200))
		}
	}
	sort.Strings(working)
	return machineInspection{status: st, total: len(sessions), working: working, sessions: sessions}
}

func (e *Engine) refuseIfWorking(ctx context.Context, h client.Host, lc client.Lifecycle, viaDestroy bool) ([]client.Session, error) {
	insp := e.inspectMachine(ctx, h, lc)
	hint := forceHint(h.Name, viaDestroy)
	if insp.statusErr != nil {
		return nil, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("cannot check whether %s is running (%v), so a session may be working", h.Name, insp.statusErr),
			Try:     Try{Text: hint},
		}
	}
	if insp.sessionsErr != nil {
		return nil, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("cannot list sessions on running host %s (%v), so a session may be working", h.Name, insp.sessionsErr),
			Try:     Try{Text: hint},
		}
	}
	if len(insp.working) > 0 {
		return nil, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("%d session(s) on %s are working: %s", len(insp.working), h.Name, strings.Join(insp.working, ", ")),
			Try:     Try{Text: hint},
		}
	}
	return insp.sessions, nil
}

func forceHint(name string, viaDestroy bool) string {
	q := client.ShellQuote(name)
	if viaDestroy {
		return brand.Name + " host destroy " + q + " --force (stops them too)"
	}
	return brand.Name + " host rm " + q + " --destroy --force (stops them too)"
}

func sameMachine(a, b client.Host) bool {
	if a.Machine == nil || b.Machine == nil {
		return false
	}
	return a.Machine.Provider == b.Machine.Provider &&
		a.Machine.ID == b.Machine.ID &&
		a.Machine.Created == b.Machine.Created
}
