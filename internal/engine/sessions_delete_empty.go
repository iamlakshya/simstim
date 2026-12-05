package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// lockSessionMachineShared acquires a shared host lock when h is an existing
// per-session machine and the caller does not already hold an exclusive host
// lock, returning a no-op unlock otherwise.
func (e *Engine) lockSessionMachineShared(ctx context.Context, h client.Host, lockHeld bool) (func(), error) {
	if !h.IsSessionMachine() || lockHeld {
		return func() {}, nil
	}
	return e.store.LockHostShared(e.clientCtx(ctx), h.Name)
}

// DestroyEmptySessionMachine destroys per-session provider host h only after
// locking h exclusively (blocking concurrent local session starts on h),
// verifying the saved host entry still names the same machine, draining new
// session starts on the host, and confirming via the host's session list that
// zero sessions remain. If another session remains, it restores any drain mark
// it added and returns (false, nil).
func (e *Engine) DestroyEmptySessionMachine(ctx context.Context, h client.Host) (bool, error) {
	if !h.IsSessionMachine() {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, cancelledError(err)
	}
	checkCtx, cancelCheck := context.WithTimeout(ctx, 60*time.Second)
	defer cancelCheck()
	cctx := e.clientCtx(checkCtx)

	unlock, err := e.store.LockHost(cctx, h.Name, "prune")
	if err != nil {
		return false, FromError(err)
	}
	defer unlock()

	target, found, err := e.findMatchingSessionMachine(h)
	if err != nil || !found {
		return false, err
	}

	lc, err := client.OpenMachineContext(cctx, target)
	if err != nil {
		return false, FromError(err)
	}
	sctx, scancel := context.WithTimeout(cctx, 30*time.Second)
	st, stErr := lc.Status(sctx)
	scancel()
	if stErr != nil {
		return false, FromError(stErr)
	}
	if st == client.MachineMissing {
		destroyCtx, cancelDestroy := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancelDestroy()
		if ferr := e.forgetMatchingSessionMachine(e.clientCtx(destroyCtx), target); ferr != nil {
			return false, ferr
		}
		return true, nil
	}
	if st != client.MachineRunning {
		return false, &Error{
			Code:    "sessions_working",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("cannot verify whether %s has remaining sessions (%s), so its machine was kept", target.Name, st),
			Try:     Try{Action: "host rm", Args: []string{safeHostHintArg(target.Name), "--destroy"}},
		}
	}

	empty, drainedByPrune, err := e.drainAndCheckEmptySessionMachine(ctx, cctx, target)
	if err != nil || !empty {
		return false, err
	}

	destroyCtx, cancelDestroy := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancelDestroy()
	dcctx := e.clientCtx(destroyCtx)
	if err := destroyMachineIgnoringMissing(dcctx, lc); err != nil {
		if drainedByPrune {
			e.bestEffortUndrainMachine(dcctx, target)
		}
		return false, FromError(err)
	}
	if ferr := e.forgetMatchingSessionMachine(dcctx, target); ferr != nil {
		return false, ferr
	}
	return true, nil
}

func (e *Engine) findMatchingSessionMachine(h client.Host) (client.Host, bool, error) {
	cur, err := e.store.FindHost(h.Name)
	switch {
	case err == nil:
		if !sameMachine(h, cur) {
			return client.Host{}, false, &Error{
				Code:    "host_changed",
				Kind:    client.KindFailed,
				Message: h.Name + " changed before its per-session machine could be removed",
				Try:     Try{Action: "host show", Args: []string{safeHostHintArg(h.Name)}},
			}
		}
		return cur, true, nil
	case isHostNotFoundErr(err):
		return client.Host{}, false, nil
	default:
		return client.Host{}, false, FromError(err)
	}
}

func (e *Engine) forgetMatchingSessionMachine(cctx context.Context, target client.Host) error {
	if err := e.store.ForgetHostIfUnchanged(cctx, target); err != nil && !isHostNotFoundErr(err) {
		return &Error{
			Code:    "cleanup_failed",
			Kind:    client.KindFailed,
			Message: "destroyed " + target.Name + ", but could not remove it from hosts.toml: " + err.Error(),
			Try:     Try{Action: "host rm", Args: []string{safeHostHintArg(target.Name)}},
		}
	}
	return nil
}

func sessionMachineKeepError(outerCtx context.Context, hostName, action string, err error) error {
	if outerCtx.Err() != nil {
		return cancelledError(outerCtx.Err())
	}
	if errors.Is(err, context.Canceled) {
		return cancelledError(err)
	}
	return &Error{
		Code:    "sessions_working",
		Kind:    client.KindFailed,
		Message: fmt.Sprintf("cannot %s on %s (%v), so its machine was kept", action, hostName, err),
		Try:     Try{Action: "host rm", Args: []string{safeHostHintArg(hostName), "--destroy"}},
		Err:     err,
	}
}

func (e *Engine) drainAndCheckEmptySessionMachine(outerCtx, cctx context.Context, target client.Host) (empty, drainedByPrune bool, err error) {
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(cctx)), target, false)
	if err != nil {
		return false, false, sessionMachineKeepError(outerCtx, target.Name, "check remaining sessions", err)
	}
	defer conn.Close()

	info, err := conn.Doctor(cctx)
	if err != nil {
		return false, false, sessionMachineKeepError(outerCtx, target.Name, "check drain state", err)
	}
	if info.Drain != nil && info.Drain.Reason == api.DrainReasonPurge {
		return false, false, &Error{
			Code:    "host_busy",
			Kind:    client.KindFailed,
			Message: target.Name + " is being purged, so its machine was kept",
			Try:     Try{Action: "host show", Args: []string{safeHostHintArg(target.Name)}},
		}
	}
	if info.Drain == nil || !info.Drain.Draining {
		if _, err := conn.Drain(cctx, true, "prune"); err != nil {
			return false, false, sessionMachineKeepError(outerCtx, target.Name, "drain", err)
		}
		drainedByPrune = true
	}

	restoreDrain := func() error {
		if !drainedByPrune {
			return nil
		}
		uctx, ucancel := context.WithTimeout(context.WithoutCancel(cctx), 15*time.Second)
		defer ucancel()
		_, uerr := conn.Drain(uctx, false, "")
		return uerr
	}

	sessions, err := conn.Sessions(cctx)
	if err != nil {
		_ = restoreDrain()
		return false, false, sessionMachineKeepError(outerCtx, target.Name, "list remaining sessions", err)
	}
	if len(sessions) > 0 {
		if uerr := restoreDrain(); uerr != nil {
			return false, false, &Error{
				Code:    "cleanup_failed",
				Kind:    client.KindFailed,
				Message: fmt.Sprintf("kept %s because %d session(s) remain, but could not clear its prune drain mark: %v", target.Name, len(sessions), uerr),
				Try:     Try{Action: "host set", Args: []string{safeHostHintArg(target.Name), "drain=off"}},
				Err:     uerr,
			}
		}
		return false, false, nil
	}
	return true, drainedByPrune, nil
}

func (e *Engine) bestEffortUndrainMachine(cctx context.Context, target client.Host) {
	uctx, cancel := context.WithTimeout(cctx, 15*time.Second)
	defer cancel()
	conn, err := client.Dial(client.WithoutInstall(client.WithoutWake(uctx)), target, false)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Drain(uctx, false, "")
}
