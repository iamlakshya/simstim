package client

import (
	"context"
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
// nil once ctx is cancelled and all host goroutines have exited.
func WatchEventsReconnect(ctx context.Context, opts NotifyWatchOptions) error {
	opts = normalizeNotifyWatchOpts(opts)
	mgr := &hostWatchManager{
		opts:    opts,
		cancels: make(map[string]context.CancelFunc),
		hosts:   make(map[string]Host),
	}
	mgr.syncHosts(ctx, opts.Hosts)

	if !opts.SingleHost && opts.LoadHosts != nil && opts.RefreshEvery > 0 {
		mgr.runRefreshLoop(ctx, opts.RefreshEvery)
	} else {
		<-ctx.Done()
	}

	mgr.stopAll()
	mgr.wg.Wait()
	return nil
}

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
	opts    NotifyWatchOptions
	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	hosts   map[string]Host
	wg      sync.WaitGroup
}

func (m *hostWatchManager) runRefreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			list, err := m.opts.LoadHosts()
			if err != nil {
				continue
			}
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
				return m.opts.OnEvent(ev)
			}
			return nil
		})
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
		if !waitWatchBackoff(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, m.opts.MaxBackoff)
	}
}

func waitWatchBackoff(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
