package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

const (
	defaultEventSnapshotTimeout = 30 * time.Second
	maxSnapshotEvents           = 10_000
)

type snapshotCapReachedError struct{}

func (snapshotCapReachedError) Error() string { return "event snapshot cap reached" }

type hostEventErr struct {
	host string
	err  error
}

// WatchEventsRequest configures Engine.WatchEvents for a snapshot or live
// stream across one host, one session or every saved host.
type WatchEventsRequest struct {
	// Hosts explicitly supplies the target hosts to watch. When empty, Engine
	// resolves Host (if set) or loads every saved host from its Store.
	Hosts []client.Host
	// Host optionally selects a single saved host by name when Hosts is empty.
	Host string
	// Session optionally filters events to one session ID (or <host>/<session>
	// when resolved through ResolveWatchTarget).
	Session string
	// SingleHost reports whether the caller explicitly targeted one host
	// (so stopped hosts may wake on single-host calls, whereas multi-host calls
	// pass client.WithoutWake). Inferred automatically when Hosts is empty.
	SingleHost bool
	// Follow holds one stream open per host and emits new events as they arrive
	// until ctx is cancelled or emit returns an error. When false, WatchEvents
	// collects a chronological snapshot across hosts and emits it in order.
	Follow bool
	// Limit optionally caps the number of recent events requested from each host.
	Limit int
	// SnapshotTimeout bounds each host's snapshot RPC. Zero defaults to 30s.
	SnapshotTimeout time.Duration
	// AllowEmptyHosts permits an empty host list without returning a no_hosts
	// error.
	AllowEmptyHosts bool
	// OnError optionally receives per-host failures during multi-host
	// snapshots (when at least one other host succeeds) and multi-host live
	// follows so partial failures are never silently dropped.
	OnError func(host string, err error)
}

// WatchTarget is a validated, resolved target ready for snapshot reading or
// live event streaming without waking stopped hosts.
type WatchTarget struct {
	Hosts      []client.Host
	WireReq    api.EventsWatchArgs
	SingleHost bool
	OnError    func(host string, err error)
}

// ReconnectEventsRequest configures Engine.WatchEventsReconnect for long-lived
// reconnecting multi-host event watching (`events --follow --notify`).
type ReconnectEventsRequest struct {
	Hosts          []client.Host
	Host           string
	Session        string
	SingleHost     bool
	AllowEmpty     bool
	OnEvent        func(api.WatchEvent) error
	OnError        func(host string, err error)
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	StableAfter    time.Duration
	RefreshEvery   time.Duration
}

// WatchEvents reads a multi-host chronological event snapshot or follows live
// events across one or more hosts, serialising calls to emit.
func (e *Engine) WatchEvents(ctx context.Context, req WatchEventsRequest, emit func(api.WatchEvent) error) error {
	hosts, singleHost, err := e.resolveEventHosts(req.Hosts, req.Host, req.SingleHost, req.AllowEmptyHosts)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return nil
	}
	args := api.EventsWatchArgs{
		Session: req.Session,
		Follow:  req.Follow,
		Limit:   req.Limit,
	}
	if !req.Follow {
		collected, err := e.collectEventsSnapshot(ctx, hosts, singleHost, args, req.SnapshotTimeout, req.OnError)
		if err != nil {
			return err
		}
		if emit == nil {
			return nil
		}
		for _, ev := range collected {
			if err := emit(ev); err != nil {
				return err
			}
		}
		return nil
	}
	return e.followEvents(ctx, hosts, singleHost, args, emit, req.OnError)
}

// WatchEventsSnapshot collects a chronologically sorted event snapshot across
// the target hosts.
func (e *Engine) WatchEventsSnapshot(ctx context.Context, req WatchEventsRequest) ([]api.WatchEvent, error) {
	req.Follow = false
	out := make([]api.WatchEvent, 0)
	err := e.WatchEvents(ctx, req, func(ev api.WatchEvent) error {
		out = append(out, ev)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// WatchEventsReconnect holds one reconnecting streaming events.watch connection
// per host, refreshing hosts from e's Store when watching all saved hosts.
func (e *Engine) WatchEventsReconnect(ctx context.Context, req ReconnectEventsRequest) error {
	hosts, singleHost, err := e.resolveEventHosts(req.Hosts, req.Host, req.SingleHost, req.AllowEmpty)
	if err != nil {
		return err
	}
	opts := client.NotifyWatchOptions{
		Hosts:          hosts,
		SessionID:      req.Session,
		SingleHost:     singleHost,
		Watch:          e.watchHost,
		OnEvent:        req.OnEvent,
		OnError:        req.OnError,
		InitialBackoff: req.InitialBackoff,
		MaxBackoff:     req.MaxBackoff,
		StableAfter:    req.StableAfter,
		RefreshEvery:   req.RefreshEvery,
	}
	if !singleHost {
		opts.LoadHosts = e.store.LoadHosts
	}
	return client.WatchEventsReconnect(e.clientCtx(ctx), opts)
}

// ResolveWatchTarget validates req and resolves its target hosts and optional
// session ID without waking stopped hosts.
func (e *Engine) ResolveWatchTarget(ctx context.Context, req WatchEventsRequest) (WatchTarget, error) {
	if err := ctx.Err(); err != nil {
		return WatchTarget{}, FromError(err)
	}
	if req.Limit < 0 {
		return WatchTarget{}, &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("limit must be zero or positive, not %d", req.Limit),
			Try:     Try{Text: "Omit limit or pass a positive integer."},
		}
	}
	hosts, sessionID, err := e.resolveWatchTarget(ctx, req.Host, req.Session)
	if err != nil {
		return WatchTarget{}, err
	}
	if len(hosts) == 0 && req.Follow && !req.AllowEmptyHosts {
		return WatchTarget{}, noHostsError()
	}
	return WatchTarget{
		Hosts:      hosts,
		SingleHost: req.SingleHost,
		OnError:    req.OnError,
		WireReq: api.EventsWatchArgs{
			Session: sessionID,
			Follow:  req.Follow,
			Limit:   req.Limit,
		},
	}, nil
}

// WatchEventsResolved executes a previously resolved WatchTarget, returning a
// chronological snapshot when Follow is false or streaming live events into
// emit until ctx is cancelled when Follow is true.
func (e *Engine) WatchEventsResolved(ctx context.Context, target WatchTarget, emit func(api.WatchEvent) error) ([]api.WatchEvent, error) {
	if len(target.Hosts) == 0 {
		return []api.WatchEvent{}, nil
	}
	if !target.WireReq.Follow {
		collected, err := e.collectEventsSnapshot(ctx, target.Hosts, target.SingleHost, target.WireReq, 0, target.OnError)
		if err != nil {
			return nil, FromError(err)
		}
		return collected, nil
	}
	if err := e.followEvents(ctx, target.Hosts, target.SingleHost, target.WireReq, emit, target.OnError); err != nil {
		return nil, FromError(err)
	}
	return nil, nil
}

func (e *Engine) resolveWatchTarget(ctx context.Context, rawHost, rawSession string) ([]client.Host, string, error) {
	hostName := strings.TrimSpace(rawHost)
	sessRef := strings.TrimSpace(rawSession)

	if sessRef != "" {
		if strings.Contains(sessRef, "/") {
			if hostName != "" {
				addrHost, _, _ := strings.Cut(sessRef, "/")
				if addrHost != hostName {
					return nil, "", &Error{
						Code:    "two_hosts",
						Kind:    client.KindUsage,
						Message: fmt.Sprintf("host %q does not match session address %q", hostName, sessRef),
						Try:     Try{Text: "Pass either host with a session name/ID, or session as <host>/<session>."},
					}
				}
			}
			opened, err := e.openSession(ctx, sessRef, false)
			if err != nil {
				return nil, "", err
			}
			opened.conn.Close()
			return []client.Host{opened.host}, opened.session.ID, nil
		}
		if hostName != "" {
			opened, err := e.openSessionOnHost(ctx, hostName, sessRef, false)
			if err != nil {
				return nil, "", err
			}
			opened.conn.Close()
			return []client.Host{opened.host}, opened.session.ID, nil
		}
		opened, err := e.openSession(ctx, sessRef, false)
		if err != nil {
			return nil, "", err
		}
		opened.conn.Close()
		return []client.Host{opened.host}, opened.session.ID, nil
	}

	if hostName != "" {
		h, err := e.store.FindHost(hostName)
		if err != nil {
			return nil, "", FromError(err)
		}
		return []client.Host{h}, "", nil
	}

	hosts, err := e.store.LoadHosts()
	if err != nil {
		return nil, "", FromError(err)
	}
	return hosts, "", nil
}

func (e *Engine) resolveEventHosts(explicit []client.Host, hostName string, explicitSingle, allowEmpty bool) ([]client.Host, bool, error) {
	if len(explicit) > 0 {
		return explicit, explicitSingle, nil
	}
	if name := strings.TrimSpace(hostName); name != "" {
		h, err := e.store.FindHost(name)
		if err != nil {
			return nil, true, err
		}
		return []client.Host{h}, true, nil
	}
	hosts, err := e.store.LoadHosts()
	if err != nil {
		return nil, false, err
	}
	if len(hosts) == 0 && !allowEmpty {
		return nil, false, noHostsError()
	}
	return hosts, false, nil
}

func noHostsError() *Error {
	return &Error{
		Code:    "no_hosts",
		Kind:    client.KindFailed,
		Message: "no hosts yet",
		Try:     Try{Action: "host add", Args: []string{"<name>"}},
	}
}

func (e *Engine) watchHost(ctx context.Context, h client.Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
	cctx := e.clientCtx(ctx)
	if e.watchHostEvents != nil {
		return e.watchHostEvents(cctx, h, args, emit)
	}
	return client.WatchEvents(cctx, h, args, emit)
}

func (e *Engine) collectEventsSnapshot(ctx context.Context, hosts []client.Host, singleHost bool, args api.EventsWatchArgs, timeout time.Duration, onError func(host string, err error)) ([]api.WatchEvent, error) {
	if timeout <= 0 {
		timeout = defaultEventSnapshotTimeout
	}
	var mu sync.Mutex
	collected := make([]api.WatchEvent, 0)
	var firstErr error
	var hostErrs []hostEventErr
	answered := 0

	sem := make(chan struct{}, maxBareLookupConcurrency)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h client.Host) {
			defer wg.Done()
			hostEvents, err := e.collectHostSnapshotBounded(ctx, sem, h, singleHost, args, timeout)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				hostErrs = append(hostErrs, hostEventErr{host: h.Name, err: err})
				return
			}
			answered++
			collected = append(collected, hostEvents...)
		}(h)
	}
	wg.Wait()
	if answered == 0 && firstErr != nil {
		return nil, firstErr
	}
	reportSnapshotHostErrors(hostErrs, onError)
	sortWatchEvents(collected)
	if len(collected) > maxSnapshotEvents {
		collected = collected[len(collected)-maxSnapshotEvents:]
	}
	return collected, nil
}

func (e *Engine) collectHostSnapshotBounded(ctx context.Context, sem chan struct{}, h client.Host, singleHost bool, args api.EventsWatchArgs, timeout time.Duration) ([]api.WatchEvent, error) {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	watchCtx := hctx
	if !singleHost {
		watchCtx = client.WithoutWake(hctx)
	}
	var hostEvents []api.WatchEvent
	err := e.watchHost(watchCtx, h, args, func(ev api.WatchEvent) error {
		if len(hostEvents) >= maxSnapshotEvents {
			cancel()
			return snapshotCapReachedError{}
		}
		hostEvents = append(hostEvents, ev)
		return nil
	})
	var capErr snapshotCapReachedError
	if errors.As(err, &capErr) {
		return hostEvents, nil
	}
	return hostEvents, err
}

func reportSnapshotHostErrors(hostErrs []hostEventErr, onError func(host string, err error)) {
	if onError == nil || len(hostErrs) == 0 {
		return
	}
	sort.SliceStable(hostErrs, func(i, j int) bool { return hostErrs[i].host < hostErrs[j].host })
	for _, he := range hostErrs {
		onError(he.host, he.err)
	}
}

func sortWatchEvents(evs []api.WatchEvent) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Time.Equal(evs[j].Time) {
			return evs[i].Time.Before(evs[j].Time)
		}
		if evs[i].Host != evs[j].Host {
			return evs[i].Host < evs[j].Host
		}
		if evs[i].Session != evs[j].Session {
			return evs[i].Session < evs[j].Session
		}
		return evs[i].Event < evs[j].Event
	})
}

func (e *Engine) followEvents(ctx context.Context, hosts []client.Host, singleHost bool, args api.EventsWatchArgs, emit func(api.WatchEvent) error, onError func(host string, err error)) error {
	followCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var emitMu sync.Mutex
	var emitErr error
	safeEmit := func(ev api.WatchEvent) error {
		emitMu.Lock()
		defer emitMu.Unlock()
		if emitErr != nil {
			return emitErr
		}
		if emit == nil {
			return nil
		}
		if err := emit(ev); err != nil {
			emitErr = err
			cancel()
			return err
		}
		return nil
	}
	reportErr := func(host string, err error) {
		if onError == nil || followCtx.Err() != nil {
			return
		}
		emitMu.Lock()
		if emitErr == nil && followCtx.Err() == nil {
			onError(host, err)
		}
		emitMu.Unlock()
	}

	var hostErr error
	if len(hosts) == 1 {
		hostErr = e.watchHost(watchContext(followCtx, singleHost), hosts[0], args, safeEmit)
	} else {
		hostErr = e.followMultiHostEvents(followCtx, hosts, singleHost, args, safeEmit, reportErr)
	}

	emitMu.Lock()
	eerr := emitErr
	emitMu.Unlock()
	if eerr != nil {
		return eerr
	}
	if ctx.Err() != nil {
		return nil
	}
	return hostErr
}

func watchContext(ctx context.Context, singleHost bool) context.Context {
	if singleHost {
		return ctx
	}
	return client.WithoutWake(ctx)
}

func (e *Engine) followMultiHostEvents(ctx context.Context, hosts []client.Host, singleHost bool, args api.EventsWatchArgs, emit func(api.WatchEvent) error, reportErr func(host string, err error)) error {
	var mu sync.Mutex
	var firstErr error
	okAny := false
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h client.Host) {
			defer wg.Done()
			err := e.watchHost(watchContext(ctx, singleHost), h, args, emit)
			if err != nil {
				reportErr(h.Name, err)
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			okAny = true
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	if !okAny && firstErr != nil {
		return firstErr
	}
	return nil
}
