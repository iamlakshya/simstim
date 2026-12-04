package egress

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultGoIndexBaseURL = "https://index.golang.org"
	defaultGoProxyBaseURL = "https://proxy.golang.org"

	defaultGoIndexWaitTimeout     = 30 * time.Second
	defaultGoIndexPollInterval    = time.Second
	defaultGoIndexRefreshInterval = time.Minute
	maxGoIndexPageBytes           = 8 << 20
	maxGoIndexPagesPerSeed        = 600
	defaultMaxGoIndexEntries      = 250_000
	goIndexPageLimit              = 2000
)

var (
	errGoIndexCatchUpTimeout = errors.New("index.golang.org did not pass fetch time before timeout")
	errGoIndexClosed         = errors.New("go index mirror closed")
	errGoIndexCapacity       = errors.New("go index mirror reached entry cap; failing closed")
)

// GoIndexOptions configures an in-memory GoIndexMirror (spec 7.11).
type GoIndexOptions struct {
	Transport       http.RoundTripper
	IndexBaseURL    string
	ProxyBaseURL    string
	Now             func() time.Time
	LookupTimeout   time.Duration
	WaitTimeout     time.Duration
	PollInterval    time.Duration
	RefreshInterval time.Duration
	MaxEntries      int
	OnRefreshError  func(error)
}

type goIndexEntry struct {
	Path      string `json:"Path"`
	Version   string `json:"Version"`
	Timestamp string `json:"Timestamp"`
	ts        time.Time
}

// GoIndexMirror maintains an in-memory rolling mirror of index.golang.org for
// one egress process without opening any file on disk (spec 5.4, 7.11).
// It initialises lazily on the session's first Go module .zip download and
// refreshes new entries every minute until Close is called.
type GoIndexMirror struct {
	transport       http.RoundTripper
	indexBaseURL    string
	proxyBaseURL    string
	now             func() time.Time
	lookupTimeout   time.Duration
	waitTimeout     time.Duration
	pollInterval    time.Duration
	refreshInterval time.Duration
	maxSeedPages    int
	maxEntries      int
	onRefreshError  func(error)

	// seedSem serialises initial and expanded window walks so concurrent first
	// Go downloads wait for a single sequential walk instead of triggering
	// parallel scraping and HTTP 429 storms (spec 7.11).
	seedSem chan struct{}
	stopCh  chan struct{}

	mu           sync.Mutex
	seeded       bool
	overflowed   bool
	windowStart  time.Time
	windowDur    time.Duration
	retainDur    time.Duration
	lastTS       time.Time
	entries      map[[16]byte]time.Time
	bgStarted    bool
	closed       bool
	nextCancelID int
	cancels      map[int]context.CancelFunc
	wg           sync.WaitGroup
}

// NewGoIndexMirror creates a lazy in-memory Go module index mirror.
func NewGoIndexMirror(opts GoIndexOptions) *GoIndexMirror {
	indexBase := strings.TrimRight(opts.IndexBaseURL, "/")
	if indexBase == "" {
		indexBase = defaultGoIndexBaseURL
	}
	proxyBase := strings.TrimRight(opts.ProxyBaseURL, "/")
	if proxyBase == "" {
		proxyBase = defaultGoProxyBaseURL
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	lookupTimeout := opts.LookupTimeout
	if lookupTimeout <= 0 {
		lookupTimeout = defaultRegistryLookupTimeout
	}
	waitTimeout := opts.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultGoIndexWaitTimeout
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultGoIndexPollInterval
	}
	refreshInterval := opts.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultGoIndexRefreshInterval
	}
	rt := opts.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxGoIndexEntries
	}
	return &GoIndexMirror{
		transport:       rt,
		indexBaseURL:    indexBase,
		proxyBaseURL:    proxyBase,
		now:             nowFn,
		lookupTimeout:   lookupTimeout,
		waitTimeout:     waitTimeout,
		pollInterval:    pollInterval,
		refreshInterval: refreshInterval,
		maxSeedPages:    maxGoIndexPagesPerSeed,
		maxEntries:      maxEntries,
		onRefreshError:  opts.OnRefreshError,
		seedSem:         make(chan struct{}, 1),
		stopCh:          make(chan struct{}),
		entries:         map[[16]byte]time.Time{},
		cancels:         map[int]context.CancelFunc{},
	}
}

func (m *GoIndexMirror) beginWork(parent context.Context) (context.Context, func(), bool) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	id := m.nextCancelID
	m.nextCancelID++
	m.cancels[id] = cancel
	m.wg.Add(1)
	m.mu.Unlock()
	return ctx, func() {
		cancel()
		m.mu.Lock()
		delete(m.cancels, id)
		m.mu.Unlock()
		m.wg.Done()
	}, true
}

// Close cancels active walks and the background refresh loop, waits for all
// mirror work to finish, and frees the in-memory mirror.
func (m *GoIndexMirror) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.stopCh)
		for _, cancel := range m.cancels {
			cancel()
		}
		clear(m.cancels)
	}
	m.mu.Unlock()
	m.wg.Wait()
	m.mu.Lock()
	clear(m.entries)
	m.mu.Unlock()
}

// Check verifies whether (modPath, version) was first cached by proxy.golang.org
// within minAge using index.golang.org's Timestamp (never .info's Time,
// spec 7.11). It returns (cachedAt, tooYoung, err). When err != nil, callers
// fail closed with gate:unknown.
func (m *GoIndexMirror) Check(ctx context.Context, modPath, escMod, version, escVer string, minAge time.Duration) (cachedAt time.Time, tooYoung bool, err error) {
	if minAge <= 0 {
		return time.Time{}, false, nil
	}
	wctx, finish, ok := m.beginWork(ctx)
	if !ok {
		return time.Time{}, false, errGoIndexClosed
	}
	defer finish()

	if err := m.ensureSeeded(wctx, minAge); err != nil {
		return time.Time{}, false, err
	}
	key := goIndexKey(modPath, version)
	now := m.now().UTC()
	if ts, ok := m.lookup(key); ok {
		return ts, now.Sub(ts) < minAge, nil
	}

	// Not in the current index window: either it was cached before now-minAge,
	// OR proxy.golang.org has never cached it yet. Fetch .info from the proxy
	// to force caching (ignoring .info's author-controlled Time field) and wait
	// for index.golang.org to pass fetchTime (spec 7.11).
	fetchTime := m.now().UTC()
	if err := m.probeProxyInfo(wctx, escMod, escVer); err != nil {
		return time.Time{}, false, err
	}
	if err := m.waitForIndexPass(wctx, key, fetchTime, minAge); err != nil {
		return time.Time{}, false, err
	}
	now = m.now().UTC()
	ts, ok, overflowed, seeded := m.lookupState(key)
	if ok && now.Sub(ts) < minAge {
		return ts, true, nil
	}
	if !ok && (overflowed || !seeded) {
		return time.Time{}, false, m.capacityErr()
	}
	return time.Time{}, false, nil
}

func (m *GoIndexMirror) needsSeedLocked(wantStart time.Time, minAge time.Duration) bool {
	if !m.seeded || m.overflowed {
		return true
	}
	if wantStart.Before(m.windowStart.Add(-time.Minute)) {
		return true
	}
	return minAge > m.windowDur
}

func (m *GoIndexMirror) ensureSeeded(ctx context.Context, minAge time.Duration) error {
	now := m.now().UTC()
	wantStart := now.Add(-minAge)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errGoIndexClosed
	}
	needSeed := m.needsSeedLocked(wantStart, minAge)
	m.mu.Unlock()
	if !needSeed {
		return nil
	}

	select {
	case m.seedSem <- struct{}{}:
		defer func() { <-m.seedSem }()
	case <-m.stopCh:
		return errGoIndexClosed
	case <-ctx.Done():
		return ctx.Err()
	}

	now = m.now().UTC()
	wantStart = now.Add(-minAge)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errGoIndexClosed
	}
	needSeed = m.needsSeedLocked(wantStart, minAge)
	maxPages := m.maxSeedPages
	if needSeed {
		if m.overflowed {
			clear(m.entries)
			m.overflowed = false
			m.seeded = false
			m.windowStart = time.Time{}
			m.lastTS = time.Time{}
		}
		if minAge > m.retainDur {
			m.retainDur = minAge
		}
	}
	m.mu.Unlock()
	if !needSeed {
		return nil
	}
	defer func() {
		m.mu.Lock()
		m.retainDur = 0
		m.mu.Unlock()
	}()
	if maxPages <= 0 {
		maxPages = maxGoIndexPagesPerSeed
	}

	if err := m.walkFrom(ctx, wantStart, maxPages); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errGoIndexClosed
	}
	if m.overflowed {
		m.mu.Unlock()
		return m.capacityErr()
	}
	if !m.seeded || wantStart.Before(m.windowStart) {
		m.windowStart = wantStart
	}
	if minAge > m.windowDur {
		m.windowDur = minAge
	}
	m.retainDur = 0
	m.seeded = true
	if !m.bgStarted {
		m.bgStarted = true
		bgCtx, bgCancel := context.WithCancel(context.WithoutCancel(ctx))
		id := m.nextCancelID
		m.nextCancelID++
		m.cancels[id] = bgCancel
		m.wg.Add(1)
		go func() {
			defer func() {
				bgCancel()
				m.mu.Lock()
				delete(m.cancels, id)
				m.mu.Unlock()
				m.wg.Done()
			}()
			m.refreshLoop(bgCtx)
		}()
	}
	m.mu.Unlock()
	return nil
}

func (m *GoIndexMirror) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(m.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.refreshOnce(ctx)
		}
	}
}

func (m *GoIndexMirror) refreshOnce(ctx context.Context) {
	m.mu.Lock()
	since := m.lastTS
	overflowed := m.overflowed
	m.mu.Unlock()
	var walkErr error
	if !since.IsZero() && !overflowed {
		rctx, cancel := context.WithTimeout(ctx, m.lookupTimeout)
		walkErr = m.walkFrom(rctx, since, 10)
		cancel()
	}
	now := m.now().UTC()
	m.mu.Lock()
	if retain := m.retentionDurLocked(); retain > 0 {
		// Always prune entries safely past the active retention window even
		// when refresh fails or the mirror overflowed, without advancing
		// windowStart on error, overflow or an active window expansion.
		m.pruneOlderThanLocked(now.Add(-retain - time.Hour))
	}
	if walkErr == nil && !overflowed && !m.closed && !m.overflowed && m.retainDur == 0 && m.windowDur > 0 {
		newStart := now.Add(-m.windowDur)
		if newStart.After(m.windowStart) {
			m.windowStart = newStart
		}
	}
	m.mu.Unlock()
	if walkErr != nil && m.onRefreshError != nil {
		m.onRefreshError(walkErr)
	}
}

func (m *GoIndexMirror) waitContextErr(ctx context.Context) error {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return errGoIndexClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errGoIndexCatchUpTimeout
}

func (m *GoIndexMirror) waitPassStart(minAge time.Duration) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return time.Time{}, errGoIndexClosed
	}
	if m.overflowed {
		return time.Time{}, m.capacityErr()
	}
	if !m.lastTS.IsZero() {
		return m.lastTS, nil
	}
	return m.now().UTC().Add(-minAge), nil
}

func (m *GoIndexMirror) waitPassDone(fetchTime time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false, errGoIndexClosed
	}
	if m.overflowed {
		return false, m.capacityErr()
	}
	return !m.lastTS.Before(fetchTime), nil
}

func (m *GoIndexMirror) waitForIndexPass(ctx context.Context, key [16]byte, fetchTime time.Time, minAge time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, m.waitTimeout)
	defer cancel()

	for {
		since, err := m.waitPassStart(minAge)
		if err != nil {
			return err
		}
		if err := m.walkFrom(waitCtx, since, 20); err != nil {
			if errors.Is(err, errGoIndexClosed) || errors.Is(err, errGoIndexCapacity) {
				return err
			}
			if waitCtx.Err() != nil {
				return m.waitContextErr(ctx)
			}
			return err
		}
		if _, ok := m.lookup(key); ok {
			return nil
		}
		passed, err := m.waitPassDone(fetchTime)
		if err != nil {
			return err
		}
		if passed {
			return nil
		}

		timer := time.NewTimer(m.pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return m.waitContextErr(ctx)
		case <-timer.C:
		}
	}
}

func (m *GoIndexMirror) walkFrom(ctx context.Context, since time.Time, maxPages int) error {
	cur := since.UTC()
	for range maxPages {
		pctx, cancel := context.WithTimeout(ctx, m.lookupTimeout)
		entries, err := m.fetchPage(pctx, cur)
		cancel()
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return nil
		}
		newest, err := m.ingestPage(entries)
		if err != nil {
			return err
		}
		if len(entries) < goIndexPageLimit {
			return nil
		}
		if !newest.After(cur) {
			return fmt.Errorf("go index walk stalled on full %d-entry page at %s without advancing timestamp", len(entries), cur.Format(time.RFC3339Nano))
		}
		cur = newest
	}
	return fmt.Errorf("go index walk truncated after %d pages before reaching tail", maxPages)
}
