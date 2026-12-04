package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

// SessionDeleter is the minimal host-connection contract needed to delete a
// session and close the connection if a per-session machine is destroyed.
type SessionDeleter interface {
	DeleteNamed(ctx context.Context, id, name string) (client.DeleteResult, error)
	Close()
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
	seen := map[string]bool{}
	removedIDs := make([]string, 0, 1+len(res.Sessions))
	var cleanupErrs []error
	var cleanupWarnings []string
	addRemoved := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		removedIDs = append(removedIDs, id)
		for _, cerr := range e.cleanupDeletedSessionSideEffects(ctx, req.Host.Name, id) {
			cleanupErrs = append(cleanupErrs, cerr)
			cleanupWarnings = append(cleanupWarnings, cerr.Error())
		}
	}
	addRemoved(req.Session.ID)
	for _, cs := range res.Sessions {
		addRemoved(cs.ID)
	}
	e.store.ForgetSessions(req.Host.Name, removedIDs)

	var settings client.Settings
	if req.Settings != nil {
		settings = *req.Settings
	} else {
		var warn string
		settings, warn = e.store.LoadSettingsChecked()
		if warn != "" {
			cleanupWarnings = append(cleanupWarnings, warn)
		}
	}
	e.EmitLaptopEvent(ctx, settings, client.HookInput{
		Event:   client.LaptopHookRm,
		Host:    req.Host.Name,
		Session: client.HookSession(req.Session),
	})
	for _, cs := range res.Sessions {
		if cs.ID == req.Session.ID {
			continue
		}
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookRm,
			Host:    req.Host.Name,
			Session: client.HookSession(cs),
		})
	}

	cleanupErr := errors.Join(cleanupErrs...)
	destroyed := false
	if SessionMachineOwnsSession(e.store, req.Host, &req.Session) {
		req.Conn.Close()
		if err := e.DestroySessionMachine(ctx, req.Host); err != nil {
			return DeleteSessionResult{
				Result:          res,
				CleanupWarnings: cleanupWarnings,
				CleanupErr:      cleanupErr,
			}, err
		}
		destroyed = true
	}
	out := DeleteSessionResult{
		Result:           res,
		MachineDestroyed: destroyed,
		CleanupWarnings:  cleanupWarnings,
		CleanupErr:       cleanupErr,
	}
	if cleanupErr != nil {
		return out, &Error{
			Code:    "cleanup_failed",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("deleted %s on %s, but local cleanup failed: %v", req.Session.ID, req.Host.Name, cleanupErr),
			Try:     Try{Text: "Check permissions on " + e.store.AbbrevPath(e.store.StateDir()) + " and stop any remaining sync process."},
			Err:     cleanupErr,
		}
	}
	return out, nil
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

func (e *Engine) stopSessionSync(ctx context.Context, hostName, sessionID string) {
	_ = e.stopSessionSyncErr(ctx, hostName, sessionID)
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
