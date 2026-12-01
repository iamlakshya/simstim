package client

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	defaultWatchInitialBackoff = 2 * time.Second
	defaultWatchMaxBackoff     = 60 * time.Second
	defaultWatchStableAfter    = 30 * time.Second
	defaultWatchHostRefresh    = 30 * time.Second
)

// NotifyWatchOptions configures reconnecting multi-host event streaming for
// `events --follow --notify`.
type NotifyWatchOptions struct {
	Hosts          []Host
	LoadHosts      func() ([]Host, error)
	SessionID      string
	SingleHost     bool
	Watch          func(ctx context.Context, h Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error
	OnEvent        func(api.WatchEvent) error
	OnError        func(host string, err error)
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	StableAfter    time.Duration
	RefreshEvery   time.Duration
}

// WatchEventsReconnect holds one streaming `events.watch` connection open per
// host, reconnecting with exponential backoff after drops or sleep, and
// refreshing hosts from LoadHosts when watching all saved hosts. It returns
// nil once ctx is cancelled and all host goroutines have exited, or the first
// non-nil error returned by opts.OnEvent after cancelling and joining all
// watchers.
func WatchEventsReconnect(ctx context.Context, opts NotifyWatchOptions) error {
	opts = normalizeNotifyWatchOpts(opts)
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	mgr := &hostWatchManager{
		opts:      opts,
		runCancel: runCancel,
		cancels:   make(map[string]context.CancelFunc),
		hosts:     make(map[string]Host),
	}
	mgr.syncHosts(runCtx, opts.Hosts)

	if !opts.SingleHost && opts.LoadHosts != nil && opts.RefreshEvery > 0 {
		mgr.runRefreshLoop(runCtx, opts.RefreshEvery)
	} else {
		<-runCtx.Done()
	}

	mgr.stopAll()
	mgr.wg.Wait()
	return mgr.fatal()
}

type watchConsumerError struct {
	err error
}

func (e watchConsumerError) Error() string { return e.err.Error() }
func (e watchConsumerError) Unwrap() error { return e.err }

func normalizeNotifyWatchOpts(opts NotifyWatchOptions) NotifyWatchOptions {
	if opts.Watch == nil {
		opts.Watch = WatchEvents
	}
	if opts.InitialBackoff <= 0 {
		opts.InitialBackoff = defaultWatchInitialBackoff
	}
	if opts.MaxBackoff < opts.InitialBackoff {
		opts.MaxBackoff = max(defaultWatchMaxBackoff, opts.InitialBackoff)
	}
	if opts.StableAfter <= 0 {
		opts.StableAfter = defaultWatchStableAfter
	}
	if opts.RefreshEvery <= 0 && opts.LoadHosts != nil {
		opts.RefreshEvery = defaultWatchHostRefresh
	}
	return opts
}

type hostWatchManager struct {
	opts      NotifyWatchOptions
	runCancel context.CancelFunc
	mu        sync.Mutex
	fatalErr  error
	cancels   map[string]context.CancelFunc
	hosts     map[string]Host
	wg        sync.WaitGroup
}

func (m *hostWatchManager) failFatal(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	if m.fatalErr == nil {
		m.fatalErr = err
	}
	cancel := m.runCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *hostWatchManager) fatal() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fatalErr
}

func (m *hostWatchManager) runRefreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	reportedRefreshErr := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			list, err := m.opts.LoadHosts()
			if err != nil {
				if !reportedRefreshErr && m.opts.OnError != nil {
					reportedRefreshErr = true
					m.opts.OnError("", err)
				}
				continue
			}
			reportedRefreshErr = false
			m.syncHosts(ctx, list)
		}
	}
}

func (m *hostWatchManager) syncHosts(ctx context.Context, list []Host) {
	want := make(map[string]Host, len(list))
	for _, h := range list {
		want[h.Name] = h
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for name, cancel := range m.cancels {
		next, ok := want[name]
		if !ok || !HostsEqual(m.hosts[name], next) {
			cancel()
			delete(m.cancels, name)
			delete(m.hosts, name)
		}
	}
	for name, h := range want {
		if _, running := m.cancels[name]; running {
			continue
		}
		hctx, cancel := context.WithCancel(ctx)
		m.cancels[name] = cancel
		m.hosts[name] = h
		m.wg.Add(1)
		go m.watchHost(hctx, h)
	}
}

func (m *hostWatchManager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, cancel := range m.cancels {
		cancel()
		delete(m.cancels, name)
		delete(m.hosts, name)
	}
}

func (m *hostWatchManager) watchHost(ctx context.Context, h Host) {
	defer m.wg.Done()
	backoff := m.opts.InitialBackoff
	reportedErr := false
	req := api.EventsWatchArgs{
		Session: m.opts.SessionID,
		Follow:  true,
	}

	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		gotEvent := false
		// Never wake a stopped host from the background notification reconnect
		// loop, whether watching one host or all saved hosts.
		watchCtx := WithoutWake(ctx)
		err := m.opts.Watch(watchCtx, h, req, func(ev api.WatchEvent) error {
			gotEvent = true
			reportedErr = false
			if m.opts.OnEvent != nil {
				if cerr := m.opts.OnEvent(ev); cerr != nil {
					return watchConsumerError{err: cerr}
				}
			}
			return nil
		})
		var ce watchConsumerError
		if errors.As(err, &ce) {
			m.failFatal(ce.err)
			return
		}
		if ctx.Err() != nil {
			return
		}
		if gotEvent || time.Since(started) >= m.opts.StableAfter {
			backoff = m.opts.InitialBackoff
		}
		if err != nil && !reportedErr && m.opts.OnError != nil {
			reportedErr = true
			m.opts.OnError(h.Name, err)
		}
		if sleepContext(ctx, backoff) != nil {
			return
		}
		backoff = min(backoff*2, m.opts.MaxBackoff)
	}
}
