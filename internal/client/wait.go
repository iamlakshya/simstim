package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// Supported target states for `wait --until` and `send --wait` (DX 12, decision 0067).
const (
	WaitIdle       = "idle"
	WaitNeedsInput = "needs_input"
	WaitEnded      = "ended"
	WaitRunning    = "running"

	// DefaultWaitTimeout is the default limit for `wait` and `send --wait`.
	DefaultWaitTimeout = 30 * time.Minute
)

// WaitTargets returns a fresh copy of the valid state names accepted by
// `wait --until` and `send --wait` in documented order.
func WaitTargets() []string {
	return []string{WaitIdle, WaitNeedsInput, WaitEnded, WaitRunning}
}

// ParseWaitTarget validates and normalises a wait target state name.
func ParseWaitTarget(raw, flagName string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case WaitIdle, WaitNeedsInput, WaitEnded, WaitRunning:
		return norm, nil
	default:
		return "", &UserError{
			Msg:  fmt.Sprintf("%s %q is not a valid state (expected idle, needs_input, ended or running)", flagName, raw),
			Hint: fmt.Sprintf("Pass %s idle, needs_input, ended or running.", flagName),
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
}

// SessionMatchesWaitTarget reports whether session snapshot s satisfies target.
func SessionMatchesWaitTarget(s Session, target string) bool {
	switch target {
	case WaitIdle:
		return s.Alive && s.State == api.StateIdle
	case WaitNeedsInput:
		return s.Alive && s.State == api.StateNeedsInput
	case WaitEnded:
		return Ended(s) || (!s.Alive && s.State != api.StateStarting)
	case WaitRunning:
		return s.Alive && (s.State == api.StateWorking || s.State == api.StateIdle || s.State == api.StateNeedsInput)
	default:
		return false
	}
}

// EventMatchesWaitTarget reports whether a live WatchEvent indicates that its
// session reached target.
func EventMatchesWaitTarget(ev api.WatchEvent, target string) bool {
	switch target {
	case WaitIdle:
		return (ev.Event == api.EventStateChanged && ev.State == api.StateIdle) ||
			ev.Event == api.EventTurnDone
	case WaitNeedsInput:
		return (ev.Event == api.EventStateChanged && ev.State == api.StateNeedsInput) ||
			ev.Event == api.EventNeedsInput ||
			ev.Event == api.EventEgressHeld
	case WaitEnded:
		if ev.Event == api.EventEnded || ev.Event == api.EventSandboxStopped || ev.Event == api.EventSandboxError {
			return true
		}
		return ev.Event == api.EventStateChanged && api.IsEndedState(ev.State)
	case WaitRunning:
		if ev.Event == api.EventSandboxReady {
			return true
		}
		return ev.Event == api.EventStateChanged && isRunningState(ev.State)
	default:
		return false
	}
}

func isRunningState(state string) bool {
	switch state {
	case api.StateWorking, api.StateIdle, api.StateNeedsInput:
		return true
	default:
		return false
	}
}

// WaitOptions configures WaitSession.
type WaitOptions struct {
	Target     string
	Timeout    time.Duration
	AfterSend  bool
	Initial    *Session
	BeforeWait func(ctx context.Context) error
}

type waitStream struct {
	cancel context.CancelFunc
	ready  <-chan struct{}
	events <-chan api.WatchEvent
	errCh  <-chan error
	joined bool
}

var (
	watchWaitEvents  = watchEvents
	fetchWaitSession = fetchSession
)

func startWaitStream(ctx context.Context, h Host, sessionID string) *waitStream {
	streamCtx, cancel := context.WithCancel(ctx)
	readyCh := make(chan struct{})
	// Buffer up to 32 events so fast transitions arriving during BeforeWait or
	// initial session fetch do not stall the watch reader before waitForSessionEvent drains them.
	evCh := make(chan api.WatchEvent, 32)
	errCh := make(chan error, 1)
	readyClosed := false
	closeReady := func() {
		if !readyClosed {
			readyClosed = true
			close(readyCh)
		}
	}
	go func() {
		err := watchWaitEvents(streamCtx, h, api.EventsWatchArgs{
			Session: sessionID,
			Follow:  true,
		}, closeReady, func(ev api.WatchEvent) error {
			select {
			case evCh <- ev:
				return nil
			case <-streamCtx.Done():
				return streamCtx.Err()
			}
		})
		// Record err before closing evCh and readyCh so waitForSessionEvent
		// drains every buffered event before reading the stream error, and
		// WaitSession sees any pre-ready error before running opts.BeforeWait.
		errCh <- err
		close(evCh)
		closeReady()
	}()
	return &waitStream{cancel: cancel, ready: readyCh, events: evCh, errCh: errCh}
}

func (ws *waitStream) stop() {
	ws.cancel()
	if !ws.joined {
		ws.joined = true
		<-ws.errCh
	}
}

// WaitSession waits until sessionID on h reaches opts.Target using the host's
// streaming `events.watch` feed without polling. The event stream is opened
// before checking the initial state (or running opts.BeforeWait) so no state
// transition can be missed. It returns the final Session snapshot on match,
// KindTimeout (exit 124) on timeout, or KindNotFound (exit 3) if the session
// disappears.
func WaitSession(ctx context.Context, h Host, conn *Conn, sessionID string, opts WaitOptions) (Session, error) {
	if !conn.HasFeature(api.FeatureEvents) {
		return Session{}, &UserError{
			Msg:  "the helper on " + h.Name + " is too old for wait",
			Hint: brand.Name + " host upgrade " + ShellQuote(h.Name),
			Code: "wall_helper_old",
		}
	}
	waitCtx := ctx
	if opts.Timeout > 0 {
		var cancelTimeout context.CancelFunc
		waitCtx, cancelTimeout = context.WithTimeout(ctx, opts.Timeout)
		defer cancelTimeout()
	}

	initial := Session{ID: sessionID}
	if opts.Initial != nil {
		initial = *opts.Initial
	}

	ws := startWaitStream(waitCtx, h, sessionID)
	defer ws.stop()

	select {
	case <-ws.ready:
	case <-waitCtx.Done():
		return Session{}, waitContextError(ctx, waitCtx, h.Name, initial, opts)
	}
	if len(ws.events) == 0 {
		select {
		case err := <-ws.errCh:
			ws.joined = true
			return Session{}, wrapWaitStreamError(ctx, waitCtx, h.Name, initial, opts, err)
		default:
		}
	}

	if opts.BeforeWait != nil {
		if err := opts.BeforeWait(waitCtx); err != nil {
			return Session{}, waitOrRawError(ctx, waitCtx, h.Name, initial, opts, err)
		}
	}

	cur, found, err := fetchWaitSession(waitCtx, conn, sessionID)
	if err != nil {
		return Session{}, waitOrRawError(ctx, waitCtx, h.Name, initial, opts, err)
	}
	if !found {
		return Session{}, sessionGoneError(h.Name, sessionID)
	}
	if (!opts.AfterSend || opts.Target == WaitRunning) && SessionMatchesWaitTarget(cur, opts.Target) {
		return cur, nil
	}
	return waitForSessionEvent(ctx, waitCtx, h.Name, conn, sessionID, cur, opts, ws)
}

func waitForSessionEvent(parentCtx, waitCtx context.Context, hostName string, conn *Conn, sessionID string, cur Session, opts WaitOptions, ws *waitStream) (Session, error) {
	for {
		select {
		case ev, ok := <-ws.events:
			if !ok {
				err := <-ws.errCh
				ws.joined = true
				return Session{}, wrapWaitStreamError(parentCtx, waitCtx, hostName, cur, opts, err)
			}
			matched, next, done, err := handleWaitEvent(parentCtx, waitCtx, hostName, conn, sessionID, cur, opts, ev)
			if done {
				return matched, err
			}
			cur = next
		case <-waitCtx.Done():
			return Session{}, waitContextError(parentCtx, waitCtx, hostName, cur, opts)
		}
	}
}

func handleWaitEvent(parentCtx, waitCtx context.Context, hostName string, conn *Conn, sessionID string, cur Session, opts WaitOptions, ev api.WatchEvent) (Session, Session, bool, error) {
	if ev.Event == api.EventSessionRemoved {
		return Session{}, cur, true, sessionGoneError(hostName, sessionID)
	}
	if EventMatchesWaitTarget(ev, opts.Target) {
		latest, ok, err := fetchWaitSession(waitCtx, conn, sessionID)
		if err != nil {
			return Session{}, cur, true, waitOrRawError(parentCtx, waitCtx, hostName, cur, opts, err)
		}
		if !ok {
			return Session{}, cur, true, sessionGoneError(hostName, sessionID)
		}
		if !SessionMatchesWaitTarget(latest, opts.Target) {
			latest = applyWaitEvent(latest, ev)
		}
		return latest, latest, true, nil
	}
	if ev.Event == api.EventEnded || ev.Event == api.EventSandboxStopped || ev.Event == api.EventSandboxError {
		latest, ok, err := fetchWaitSession(waitCtx, conn, sessionID)
		if err == nil && !ok {
			return Session{}, cur, true, sessionGoneError(hostName, sessionID)
		}
		if err == nil && ok {
			if SessionMatchesWaitTarget(latest, opts.Target) {
				return latest, latest, true, nil
			}
			return Session{}, latest, false, nil
		}
	}
	return Session{}, applyWaitEvent(cur, ev), false, nil
}

func applyWaitEvent(s Session, ev api.WatchEvent) Session {
	switch ev.Event {
	case api.EventStateChanged:
		if ev.State != "" {
			s.State = ev.State
		}
	case api.EventTurnDone:
		s.State = api.StateIdle
	case api.EventNeedsInput, api.EventEgressHeld:
		s.State = api.StateNeedsInput
	case api.EventEnded:
		s.Alive = false
		s.ExitCode = ev.ExitCode
		s.Signal = ev.Signal
		switch {
		case ev.State != "":
			s.State = ev.State
		case ev.Signal != "" || (ev.ExitCode != nil && *ev.ExitCode != 0):
			s.State = api.StateErrored
		default:
			s.State = api.StateExited
		}
	case api.EventSandboxStopped:
		s.Alive = false
		s.State = api.StateStopped
	case api.EventSandboxError:
		s.Alive = false
		s.State = api.StateErrored
	case api.EventSandboxReady:
		if s.State == "" || s.State == api.StateStarting {
			s.State = api.StateWorking
		}
	}
	return s
}

func fetchSession(ctx context.Context, conn *Conn, id string) (Session, bool, error) {
	list, err := conn.Sessions(ctx)
	if err != nil {
		return Session{}, false, err
	}
	for _, s := range list {
		if s.ID == id {
			return s, true, nil
		}
	}
	return Session{}, false, nil
}

func sessionGoneError(hostName, id string) error {
	return &UserError{
		Msg:  fmt.Sprintf("session %s on %s was removed", id, hostName),
		Hint: brand.Name + " ls " + ShellQuote(hostName),
		Code: "not_found",
		Kind: KindNotFound,
	}
}

func waitTimeoutError(hostName string, s Session, opts WaitOptions) error {
	label := s.Name
	if label == "" {
		label = s.ID
	}
	state := s.State
	if state == "" {
		state = "unknown"
	}
	return &UserError{
		Msg: fmt.Sprintf("timed out after %s waiting for %s on %s to reach %s (still %s)",
			opts.Timeout, label, hostName, opts.Target, state),
		Hint: fmt.Sprintf("%s show %s", brand.Name, CommandTarget(hostName, s.ID)),
		Code: "wait_timeout",
		Kind: KindTimeout,
	}
}

func waitContextError(parentCtx, waitCtx context.Context, hostName string, s Session, opts WaitOptions) error {
	if errors.Is(waitCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
		return waitTimeoutError(hostName, s, opts)
	}
	return &UserError{
		Msg:  "cancelled while waiting for " + s.ID + " on " + hostName,
		Hint: fmt.Sprintf("%s show %s", brand.Name, CommandTarget(hostName, s.ID)),
		Code: "cancelled",
		Kind: KindCancelled,
	}
}

func waitOrRawError(parentCtx, waitCtx context.Context, hostName string, s Session, opts WaitOptions, err error) error {
	if waitCtx.Err() != nil {
		return waitContextError(parentCtx, waitCtx, hostName, s, opts)
	}
	return err
}

func wrapWaitStreamError(parentCtx, waitCtx context.Context, hostName string, s Session, opts WaitOptions, err error) error {
	if waitCtx.Err() != nil {
		return waitContextError(parentCtx, waitCtx, hostName, s, opts)
	}
	if err == nil {
		return ErrClosed
	}
	return err
}
