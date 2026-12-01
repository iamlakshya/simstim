package engine

import (
	"context"
	"errors"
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
	addRemoved := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		removedIDs = append(removedIDs, id)
		e.cleanupDeletedSessionSideEffects(ctx, req.Host.Name, id)
	}
	addRemoved(req.Session.ID)
	for _, cs := range res.Sessions {
		addRemoved(cs.ID)
	}
	e.store.ForgetSessions(req.Host.Name, removedIDs)
	destroyed := false
	if SessionMachineOwnsSession(e.store, req.Host, &req.Session) {
		req.Conn.Close()
		if err := e.DestroySessionMachine(ctx, req.Host); err != nil {
			return DeleteSessionResult{Result: res}, err
		}
		destroyed = true
	}
	var settings client.Settings
	if req.Settings != nil {
		settings = *req.Settings
	} else {
		settings = e.store.LoadSettings()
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
	return DeleteSessionResult{Result: res, MachineDestroyed: destroyed}, nil
}

func (e *Engine) cleanupDeletedSessionSideEffects(ctx context.Context, hostName, sessionID string) {
	_ = e.store.ForgetFolderSessionsByID(hostName, sessionID)
	e.stopSessionSync(ctx, hostName, sessionID)
}

func (e *Engine) stopSessionSync(ctx context.Context, hostName, sessionID string) {
	if dir := e.store.StateDir(); dir != "" {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = mutagen.StopForSession(sctx, dir, hostName, sessionID)
	}
}

// DestroySessionMachine destroys h's provider machine (treating an already-gone
// machine as success) and forgets h from the Engine's Store.
func (e *Engine) DestroySessionMachine(ctx context.Context, h client.Host) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	lc, err := client.OpenMachineContext(e.clientCtx(dctx), h)
	if err != nil {
		return err
	}
	if err := destroyMachineIgnoringMissing(dctx, lc); err != nil {
		return err
	}
	if err := e.store.ForgetHost(dctx, h.Name); err != nil {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "host_not_found" {
			return err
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
