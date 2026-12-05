package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

// SessionDeleter is the minimal host-connection contract needed to delete a
// session and close the connection if a per-session machine is destroyed.
type SessionDeleter interface {
	DeleteNamed(ctx context.Context, id, name string) (client.DeleteResult, error)
	Close()
}

// SessionFinisher is the minimal host-connection contract needed to finish a
// throwaway (`new --rm`) session and close the connection if a per-session
// machine is destroyed.
type SessionFinisher interface {
	FinishSession(ctx context.Context, id string) (api.SessionFinishResult, error)
	Close()
}

// FinishThrowawayRequest finishes one throwaway (`new --rm`) session on an
// already-opened connection and completes shared local cleanup if removed.
type FinishThrowawayRequest struct {
	Host     client.Host
	Conn     SessionFinisher
	ID       string
	Settings *client.Settings
}

// FinishThrowawayResult describes the completed throwaway finish action.
type FinishThrowawayResult struct {
	Result           api.SessionFinishResult
	MachineDestroyed bool
	CleanupWarnings  []string
	CleanupErr       error
}

// DeleteSessionRequest deletes one session on an already-opened connection and
// performs all client-side lifecycle cleanup (session cache, folder-session
// mappings, managed sync shutdown, per-session machine destruction, and rm
// laptop hooks).
type DeleteSessionRequest struct {
	Host     client.Host
	Conn     SessionDeleter
	Session  client.Session
	Settings *client.Settings
}

// DeleteSessionResult describes the completed session deletion.
type DeleteSessionResult struct {
	Result           client.DeleteResult
	MachineDestroyed bool
	CleanupWarnings  []string
	CleanupErr       error
}

// SessionMachineOwnerID returns the immutable session ID that owns per-session
// provider host h, falling back to the persisted host-state owner record when
// hosts.toml lacks Machine.SessionID.
func SessionMachineOwnerID(st *client.Store, h client.Host) string {
	if !h.IsSessionMachine() {
		return ""
	}
	if id := strings.TrimSpace(h.Machine.SessionID); id != "" {
		return id
	}
	if st == nil {
		st = client.DefaultStore()
	}
	return st.LoadSessionMachineOwner(h.Name)
}

// SessionMachineOwnsSession reports whether per-session provider host h owns s.
func SessionMachineOwnsSession(st *client.Store, h client.Host, s *client.Session) bool {
	if !h.IsSessionMachine() || s == nil {
		return false
	}
	if id := SessionMachineOwnerID(st, h); id != "" {
		return s.ID == id
	}
	return s.Name == h.Machine.Session
}

// DeleteSession deletes req.Session on req.Host and completes all shared
// client-side lifecycle cleanup across CLI and launcher adapters.
func (e *Engine) DeleteSession(ctx context.Context, req DeleteSessionRequest) (DeleteSessionResult, error) {
	res, err := req.Conn.DeleteNamed(ctx, req.Session.ID, req.Session.Name)
	if err != nil {
		return DeleteSessionResult{}, err
	}
	destroyed, warnings, cleanupErr, err := e.completeRemovedSessions(ctx, req.Host, req.Conn.Close, req.Session, res.Sessions, req.Settings)
	return DeleteSessionResult{
		Result:           res,
		MachineDestroyed: destroyed,
		CleanupWarnings:  warnings,
		CleanupErr:       cleanupErr,
	}, err
}

// FinishThrowawaySession calls session.finish for a throwaway (`new --rm`)
// session and, when the host removes it, runs the same shared local cleanup,
// hook emission, and owner-gated per-session machine teardown as DeleteSession.
func (e *Engine) FinishThrowawaySession(ctx context.Context, req FinishThrowawayRequest) (FinishThrowawayResult, error) {
	res, err := req.Conn.FinishSession(ctx, req.ID)
	if err != nil {
		return FinishThrowawayResult{}, err
	}
	if res.Action != "removed" {
		return FinishThrowawayResult{Result: res}, nil
	}
	target := client.Session{ID: req.ID, Name: res.Name}
	destroyed, warnings, cleanupErr, err := e.completeRemovedSessions(ctx, req.Host, req.Conn.Close, target, nil, req.Settings)
	return FinishThrowawayResult{
		Result:           res,
		MachineDestroyed: destroyed,
		CleanupWarnings:  warnings,
		CleanupErr:       cleanupErr,
	}, err
}

func (e *Engine) completeRemovedSessions(
	ctx context.Context,
	host client.Host,
	closeConn func(),
	target client.Session,
	extra []client.Session,
	reqSettings *client.Settings,
) (destroyed bool, cleanupWarnings []string, cleanupErr, retErr error) {
	seen := map[string]bool{}
	removedIDs := make([]string, 0, 1+len(extra))
	var cleanupErrs []error
	addRemoved := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		removedIDs = append(removedIDs, id)
		for _, cerr := range e.cleanupDeletedSessionSideEffects(ctx, host.Name, id) {
			cleanupErrs = append(cleanupErrs, cerr)
			cleanupWarnings = append(cleanupWarnings, cerr.Error())
		}
	}
	addRemoved(target.ID)
	for _, cs := range extra {
		addRemoved(cs.ID)
	}
	e.store.ForgetSessions(host.Name, removedIDs)

	var settings client.Settings
	if reqSettings != nil {
		settings = *reqSettings
	} else {
		var warn string
		settings, warn = e.store.LoadSettingsChecked()
		if warn != "" {
			cleanupWarnings = append(cleanupWarnings, warn)
		}
	}
	e.EmitLaptopEvent(ctx, settings, client.HookInput{
		Event:   client.LaptopHookRm,
		Host:    host.Name,
		Session: client.HookSession(target),
	})
	for _, cs := range extra {
		if cs.ID == target.ID {
			continue
		}
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookRm,
			Host:    host.Name,
			Session: client.HookSession(cs),
		})
	}

	cleanupErr = errors.Join(cleanupErrs...)
	if SessionMachineOwnsSession(e.store, host, &target) {
		if closeConn != nil {
			closeConn()
		}
		if err := e.DestroySessionMachine(ctx, host); err != nil {
			return false, cleanupWarnings, cleanupErr, err
		}
		destroyed = true
	}
	if cleanupErr != nil {
		return destroyed, cleanupWarnings, cleanupErr, &Error{
			Code:    "cleanup_failed",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("deleted %s on %s, but local cleanup failed: %v", target.ID, host.Name, cleanupErr),
			Try:     Try{Text: "Check permissions on " + e.store.AbbrevPath(e.store.StateDir()) + " and stop any remaining sync process."},
			Err:     cleanupErr,
		}
	}
	return destroyed, cleanupWarnings, nil, nil
}

func (e *Engine) cleanupDeletedSessionSideEffects(ctx context.Context, hostName, sessionID string) []error {
	var errs []error
	if err := e.store.ForgetFolderSessionsByID(hostName, sessionID); err != nil {
		errs = append(errs, fmt.Errorf("forget folder session for %s/%s: %w", hostName, sessionID, err))
	}
	if err := e.stopSessionSyncErr(ctx, hostName, sessionID); err != nil {
		errs = append(errs, err)
	}
	return errs
}

func (e *Engine) stopSessionSyncErr(ctx context.Context, hostName, sessionID string) error {
	if dir := e.store.StateDir(); dir != "" {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if err := mutagen.StopForSession(sctx, dir, hostName, sessionID); err != nil {
			return fmt.Errorf("stop sync for %s/%s: %w", hostName, sessionID, err)
		}
	}
	return nil
}

// DestroySessionMachine locks h under the Engine's Store, verifies that the
// saved host entry still names the same provider machine, destroys that
// machine (treating an already-gone machine as success) and conditionally
// forgets the matching entry from the Engine's Store.
func (e *Engine) DestroySessionMachine(ctx context.Context, h client.Host) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	cctx := e.clientCtx(dctx)
	unlock, err := e.store.LockHost(cctx, h.Name, "rm")
	if err != nil {
		return FromError(err)
	}
	defer unlock()
	return e.destroySessionMachineLocked(cctx, h)
}

// DestroySessionMachineLocked destroys h's provider machine and conditionally
// forgets the matching entry from e.store. The caller must already hold
// e.store.LockHost for h.Name.
func (e *Engine) DestroySessionMachineLocked(ctx context.Context, h client.Host) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	return e.destroySessionMachineLocked(e.clientCtx(dctx), h)
}

func (e *Engine) destroySessionMachineLocked(cctx context.Context, h client.Host) error {
	target := h
	hasSaved := false
	cur, err := e.store.FindHost(h.Name)
	switch {
	case err == nil:
		if !sameMachine(h, cur) {
			return &Error{
				Code:    "host_changed",
				Kind:    client.KindFailed,
				Message: h.Name + " changed before its per-session machine could be removed",
				Try:     Try{Action: "host show", Args: []string{safeHostHintArg(h.Name)}},
			}
		}
		target = cur
		hasSaved = true
	case isHostNotFoundErr(err):
	default:
		return FromError(err)
	}

	lc, err := client.OpenMachineContext(cctx, target)
	if err != nil {
		return FromError(err)
	}
	if err := destroyMachineIgnoringMissing(cctx, lc); err != nil {
		return FromError(err)
	}
	if !hasSaved {
		return nil
	}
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

// ForgetGoneSessionMachine locks h under the Engine's Store, verifies that the
// saved host entry still names the same provider machine (including Created),
// conditionally forgets the host entry, clears folder-session and session-cache
// records, stops managed laptop sync, and returns cleanup_failed on any local
// side-effect failure.
func (e *Engine) ForgetGoneSessionMachine(ctx context.Context, h client.Host, ownerID string) error {
	cctx := e.clientCtx(ctx)
	unlock, err := e.store.LockHost(cctx, h.Name, "rm")
	if err != nil {
		return FromError(err)
	}
	defer unlock()

	cur, err := e.store.FindHost(h.Name)
	switch {
	case err == nil:
		if !sameMachine(h, cur) {
			ue := &client.UserError{
				Msg:  h.Name + " changed before its gone per-session machine could be forgotten",
				Hint: brand.Name + " host show " + safeHostHintArg(h.Name),
				Code: "host_changed",
				Kind: client.KindFailed,
			}
			return &Error{
				Code:    ue.Code,
				Kind:    ue.Kind,
				Message: ue.Msg,
				Try:     Try{Action: "host show", Args: []string{safeHostHintArg(h.Name)}},
				Err:     ue,
			}
		}
		if ferr := e.store.ForgetHostIfUnchanged(context.WithoutCancel(cctx), cur); ferr != nil && !isHostNotFoundErr(ferr) {
			return FromError(ferr)
		}
		seen := map[string]bool{}
		var ids []string
		var cleanupErrs []error
		addID := func(id string) {
			if id == "" || seen[id] {
				return
			}
			seen[id] = true
			ids = append(ids, id)
			cleanupErrs = append(cleanupErrs, e.cleanupDeletedSessionSideEffects(cctx, h.Name, id)...)
		}
		addID(ownerID)
		cache := e.store.LoadSessionCache()
		for _, s := range slices.Clone(cache.Sessions[h.Name]) {
			addID(s.ID)
		}
		e.store.ForgetSessions(h.Name, ids)
		if cleanupErr := errors.Join(cleanupErrs...); cleanupErr != nil {
			return &Error{
				Code:    "cleanup_failed",
				Kind:    client.KindFailed,
				Message: fmt.Sprintf("forgot %s, but local cleanup failed: %v", h.Name, cleanupErr),
				Try:     Try{Text: "Check permissions on " + e.store.AbbrevPath(e.store.StateDir()) + " and stop any remaining sync process."},
				Err:     cleanupErr,
			}
		}
		return nil
	case isHostNotFoundErr(err):
		return nil
	default:
		return FromError(err)
	}
}

func destroyMachineIgnoringMissing(ctx context.Context, lc client.Lifecycle) error {
	st, stErr := lc.Status(ctx)
	if stErr == nil && st == client.MachineMissing {
		return nil
	}
	if err := lc.Destroy(ctx); err != nil {
		if st2, stErr2 := lc.Status(ctx); stErr2 == nil && st2 == client.MachineMissing {
			return nil
		}
		return err
	}
	return nil
}
