package egress

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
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
	goIndexPageLimit              = 2000
)

var errGoIndexCatchUpTimeout = errors.New("index.golang.org did not pass fetch time before timeout")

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
}

type goIndexEntry struct {
	Path      string `json:"Path"`
	Version   string `json:"Version"`
	Timestamp string `json:"Timestamp"`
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

	// seedSem serialises initial and expanded window walks so concurrent first
	// Go downloads wait for a single sequential walk instead of triggering
	// parallel scraping and HTTP 429 storms (spec 7.11).
	seedSem chan struct{}

	mu          sync.Mutex
	seeded      bool
	windowStart time.Time
	windowDur   time.Duration
	lastTS      time.Time
	entries     map[[16]byte]time.Time

	bgOnce   sync.Once
	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
	closed   bool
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
	bgCtx, bgCancel := context.WithCancel(context.Background())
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
		seedSem:         make(chan struct{}, 1),
		entries:         map[[16]byte]time.Time{},
		bgCtx:           bgCtx,
		bgCancel:        bgCancel,
	}
}

// Close stops the background refresh loop and frees the in-memory mirror.
func (m *GoIndexMirror) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.bgCancel()
	m.bgWG.Wait()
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
	if err := m.ensureSeeded(ctx, minAge); err != nil {
		return time.Time{}, false, err
	}
	key := goIndexKey(modPath, version)
	now := m.now().UTC()
	if ts, ok := m.lookup(key); ok {
		if now.Sub(ts) < minAge {
			return ts, true, nil
		}
		return ts, false, nil
	}

	// Not in the current index window: either it was cached before now-minAge,
	// OR proxy.golang.org has never cached it yet. Fetch .info from the proxy
	// to force caching (ignoring .info's author-controlled Time field) and wait
	// for index.golang.org to pass fetchTime (spec 7.11).
	fetchTime := m.now().UTC()
	if err := m.probeProxyInfo(ctx, escMod, escVer); err != nil {
		return time.Time{}, false, err
	}
	if err := m.waitForIndexPass(ctx, key, fetchTime, minAge); err != nil {
		return time.Time{}, false, err
	}
	now = m.now().UTC()
	if ts, ok := m.lookup(key); ok && now.Sub(ts) < minAge {
		return ts, true, nil
	}
	return time.Time{}, false, nil
}

func (m *GoIndexMirror) needsSeedLocked(wantStart time.Time, minAge time.Duration) bool {
	if !m.seeded {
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
	needSeed := m.needsSeedLocked(wantStart, minAge)
	m.mu.Unlock()
	if !needSeed {
		return nil
	}

	select {
	case m.seedSem <- struct{}{}:
		defer func() { <-m.seedSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	now = m.now().UTC()
	wantStart = now.Add(-minAge)
	m.mu.Lock()
	needSeed = m.needsSeedLocked(wantStart, minAge)
	maxPages := m.maxSeedPages
	m.mu.Unlock()
	if !needSeed {
		return nil
	}
	if maxPages <= 0 {
		maxPages = maxGoIndexPagesPerSeed
	}

	if err := m.walkFrom(ctx, wantStart, maxPages); err != nil {
		return err
	}
	m.mu.Lock()
	if !m.seeded || wantStart.Before(m.windowStart) {
		m.windowStart = wantStart
	}
	if minAge > m.windowDur {
		m.windowDur = minAge
	}
	m.seeded = true
	closed := m.closed
	m.mu.Unlock()

	if !closed {
		m.bgOnce.Do(func() {
			m.bgWG.Add(1)
			go m.refreshLoop()
		})
	}
	return nil
}

func (m *GoIndexMirror) refreshLoop() {
	defer m.bgWG.Done()
	ticker := time.NewTicker(m.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.bgCtx.Done():
			return
		case <-ticker.C:
			m.refreshOnce(m.bgCtx)
		}
	}
}

func (m *GoIndexMirror) refreshOnce(ctx context.Context) {
	m.mu.Lock()
	since := m.lastTS
	windowDur := m.windowDur
	m.mu.Unlock()
	if !since.IsZero() {
		rctx, cancel := context.WithTimeout(ctx, m.lookupTimeout)
		_ = m.walkFrom(rctx, since, 10)
		cancel()
	}
	if windowDur > 0 {
		now := m.now().UTC()
		cutoff := now.Add(-windowDur - time.Hour)
		m.pruneOlderThan(cutoff)
		newStart := now.Add(-windowDur)
		m.mu.Lock()
		if newStart.After(m.windowStart) {
			m.windowStart = newStart
		}
		m.mu.Unlock()
	}
}

func (m *GoIndexMirror) waitForIndexPass(ctx context.Context, key [16]byte, fetchTime time.Time, minAge time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, m.waitTimeout)
	defer cancel()

	for {
		m.mu.Lock()
		since := m.lastTS
		if since.IsZero() {
			since = m.now().UTC().Add(-minAge)
		}
		m.mu.Unlock()

		if err := m.walkFrom(waitCtx, since, 20); err != nil {
			if waitCtx.Err() != nil {
				return errGoIndexCatchUpTimeout
			}
			return err
		}
		if _, ok := m.lookup(key); ok {
			return nil
		}
		m.mu.Lock()
		passed := !m.lastTS.Before(fetchTime)
		m.mu.Unlock()
		if passed {
			return nil
		}

		timer := time.NewTimer(m.pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return errGoIndexCatchUpTimeout
		case <-timer.C:
		}
	}
}

func (m *GoIndexMirror) probeProxyInfo(ctx context.Context, escMod, escVer string) error {
	pctx, cancel := context.WithTimeout(ctx, m.lookupTimeout)
	defer cancel()
	infoPath := fmt.Sprintf("/%s/@v/%s.info", escMod, escVer)
	resp, err := doTrustedRegistryGET(pctx, m.transport, m.proxyBaseURL, infoPath, "", "", nil)
	if err != nil {
		return fmt.Errorf("fetch proxy .info: %w", err)
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("proxy .info returned HTTP %d", resp.StatusCode)
	}
	return nil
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
		var newest time.Time
		m.mu.Lock()
		for _, e := range entries {
			ts, perr := time.Parse(time.RFC3339Nano, e.Timestamp)
			if perr != nil {
				continue
			}
			ts = ts.UTC()
			if ts.After(newest) {
				newest = ts
			}
			if ts.After(m.lastTS) {
				m.lastTS = ts
			}
			k := goIndexKey(e.Path, e.Version)
			if existing, ok := m.entries[k]; !ok || ts.Before(existing) {
				m.entries[k] = ts
			}
		}
		m.mu.Unlock()
		if len(entries) < goIndexPageLimit || !newest.After(cur) {
			return nil
		}
		cur = newest
	}
	return fmt.Errorf("go index walk truncated after %d pages before reaching tail", maxPages)
}

func (m *GoIndexMirror) fetchPage(ctx context.Context, since time.Time) ([]goIndexEntry, error) {
	query := fmt.Sprintf("since=%s&limit=%d", url.QueryEscape(since.UTC().Format(time.RFC3339Nano)), goIndexPageLimit)
	for attempt := range 3 {
		entries, retry, err := m.fetchPageOnce(ctx, query)
		if !retry {
			return entries, err
		}
		if attempt == 2 {
			return nil, errors.New("go index rate-limited (HTTP 429)")
		}
	}
	return nil, errors.New("go index rate-limited (HTTP 429)")
}

func (m *GoIndexMirror) fetchPageOnce(ctx context.Context, query string) ([]goIndexEntry, bool, error) {
	resp, err := doTrustedRegistryGET(ctx, m.transport, m.indexBaseURL, "/index", "", query, nil)
	if err != nil {
		return nil, false, fmt.Errorf("fetch go index: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusTooManyRequests {
		wait := parseRetryAfter(resp.Header.Get("Retry-After"))
		if wait <= 0 {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false, ctx.Err()
		case <-timer.C:
			return nil, true, nil
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("go index returned HTTP %d", resp.StatusCode)
	}

	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxGoIndexPageBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	out := make([]goIndexEntry, 0, 256)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e goIndexEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if e.Path != "" && e.Version != "" && e.Timestamp != "" {
			out = append(out, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, false, fmt.Errorf("read go index page: %w", err)
	}
	return out, false, nil
}

func (m *GoIndexMirror) lookup(key [16]byte) (time.Time, bool) {
	m.mu.Lock()
	ts, ok := m.entries[key]
	m.mu.Unlock()
	return ts, ok
}

func (m *GoIndexMirror) pruneOlderThan(cutoff time.Time) {
	m.mu.Lock()
	for k, ts := range m.entries {
		if ts.Before(cutoff) {
			delete(m.entries, k)
		}
	}
	m.mu.Unlock()
}

func goIndexKey(modPath, version string) [16]byte {
	sum := sha256.Sum256([]byte(modPath + "\x00" + version))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 || secs > 10 {
		return 0
	}
	return time.Duration(secs) * time.Second
}
