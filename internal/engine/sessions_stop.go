package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

const keepMemoryStopTimeout = 120 * time.Second

// SessionStopper is the minimal host-connection contract needed to stop a
// session.
type SessionStopper interface {
	Stop(ctx context.Context, id string) (*client.StopResult, error)
}

// SessionStopperWith is implemented by host connections that accept StopArgs
// (such as --keep-memory).
type SessionStopperWith interface {
	StopWith(ctx context.Context, args client.StopArgs) (*client.StopResult, error)
}

// StopSessionRequest stops one session while keeping its files and history.
// Callers may supply Session (resolved by Engine) or pass an already-opened
// Host, Conn and Target (such as interactive CLI resolution).
type StopSessionRequest struct {
	Session    string
	KeepMemory bool
	Host       *client.Host
	Conn       SessionStopper
	Target     *client.Session
	Settings   *client.Settings
}

// StopSessionResult is returned by Engine.StopSession.
type StopSessionResult struct {
	Host     client.Host
	Result   client.StopResult
	Warnings []string
}

// ToSchema projects r into the stable schema.Session shape.
func (r StopSessionResult) ToSchema() schema.Session {
	obj := MapSession(r.Host.Name, r.Result.Session)
	if len(r.Result.Sessions) > 1 {
		list := make([]schema.SessionItem, 0, len(r.Result.Sessions))
		for _, ss := range r.Result.Sessions {
			list = append(list, MapSessionItem(r.Host.Name, ss))
		}
		obj.Sessions = list
	}
	return obj
}

// StopSession stops one session on its host while keeping its files and
// history, stops any managed laptop sync for the stopped session(s), and emits
// LaptopHookStop events across all adapters (decision 0066).
func (e *Engine) StopSession(ctx context.Context, req StopSessionRequest) (StopSessionResult, error) {
	var (
		host     client.Host
		stopper  SessionStopper
		targetID string
	)
	if req.Conn != nil && req.Host != nil && req.Target != nil {
		host = *req.Host
		stopper = req.Conn
		targetID = req.Target.ID
	} else {
		opened, err := e.openSession(ctx, req.Session, true)
		if err != nil {
			return StopSessionResult{}, err
		}
		defer opened.conn.Close()

		var ok bool
		stopper, ok = opened.conn.(SessionStopper)
		if !ok {
			return StopSessionResult{}, &Error{
				Code:    "unsupported",
				Kind:    client.KindFailed,
				Message: "host connection does not support stopping sessions",
				Try:     Try{Text: "Run against a live host helper connection."},
			}
		}
		host = opened.host
		targetID = opened.session.ID
	}

	timeout := defaultOpTimeout
	if req.KeepMemory {
		timeout = keepMemoryStopTimeout
	}
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		res *client.StopResult
		err error
	)
	if sw, ok := stopper.(SessionStopperWith); ok {
		res, err = sw.StopWith(sctx, client.StopArgs{ID: targetID, KeepMemory: req.KeepMemory})
	} else if req.KeepMemory {
		return StopSessionResult{}, &Error{
			Code:    "unsupported",
			Kind:    client.KindFailed,
			Message: "host connection does not support stopping with --keep-memory",
			Try:     Try{Text: "Run against a live host helper connection."},
		}
	} else {
		res, err = stopper.Stop(sctx, targetID)
	}
	if err != nil {
		return StopSessionResult{}, FromError(err)
	}

	var syncErrs []error
	seenSync := map[string]bool{}
	stopSync := func(id string) {
		if id == "" || seenSync[id] {
			return
		}
		seenSync[id] = true
		if serr := e.stopSessionSyncErr(ctx, host.Name, id); serr != nil {
			syncErrs = append(syncErrs, serr)
		}
	}
	stopSync(targetID)
	stopSync(res.Session.ID)
	for _, ss := range res.Sessions {
		stopSync(ss.ID)
	}

	stopReason := stopEventReason(*res)
	var settings client.Settings
	var warnings []string
	if req.Settings != nil {
		settings = *req.Settings
	} else {
		var warn string
		settings, warn = e.store.LoadSettingsChecked()
		if warn != "" {
			warnings = append(warnings, warn)
		}
	}
	e.EmitLaptopEvent(ctx, settings, client.HookInput{
		Event:   client.LaptopHookStop,
		Host:    host.Name,
		Session: client.HookSession(res.Session),
		Reason:  stopReason,
	})
	for _, ss := range res.Sessions {
		if ss.ID == res.Session.ID {
			continue
		}
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookStop,
			Host:    host.Name,
			Session: client.HookSession(ss),
			Reason:  stopReason,
		})
	}
	for _, serr := range syncErrs {
		warnings = append(warnings, serr.Error())
	}
	out := StopSessionResult{Host: host, Result: *res, Warnings: warnings}
	if len(syncErrs) > 0 {
		cleanupErr := errors.Join(syncErrs...)
		sessID := res.Session.ID
		if sessID == "" {
			sessID = targetID
		}
		return out, &Error{
			Code:    "cleanup_failed",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("stopped %s on %s, but local cleanup failed: %v", sessID, host.Name, cleanupErr),
			Try:     Try{Text: "Check permissions on " + e.store.AbbrevPath(e.store.StateDir()) + " and stop any remaining sync process."},
			Err:     cleanupErr,
		}
	}
	return out, nil
}

func stopEventReason(res client.StopResult) string {
	switch {
	case res.AlreadyStopped && res.MemoryKept:
		return "already stopped (memory kept)"
	case res.AlreadyStopped:
		return "already stopped"
	case res.MemoryDiscarded:
		return "memory discarded"
	case res.MemoryKept:
		return "memory kept"
	default:
		return ""
	}
}
