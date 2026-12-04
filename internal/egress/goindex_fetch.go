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
	"time"
)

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

	lr := &io.LimitedReader{R: resp.Body, N: maxGoIndexPageBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	out := make([]goIndexEntry, 0, 256)
	for sc.Scan() {
		if lr.N <= 0 {
			return nil, false, fmt.Errorf("go index page exceeded %d byte limit", maxGoIndexPageBytes)
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e goIndexEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, false, fmt.Errorf("parse go index record: %w", err)
		}
		if e.Path == "" || e.Version == "" || e.Timestamp == "" {
			return nil, false, errors.New("parse go index record: missing required fields")
		}
		ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
		if err != nil {
			return nil, false, fmt.Errorf("parse go index timestamp %q: %w", e.Timestamp, err)
		}
		e.ts = ts.UTC()
		out = append(out, e)
	}
	if lr.N <= 0 {
		return nil, false, fmt.Errorf("go index page exceeded %d byte limit", maxGoIndexPageBytes)
	}
	if err := sc.Err(); err != nil {
		return nil, false, fmt.Errorf("read go index page: %w", err)
	}
	return out, false, nil
}

func goIndexKey(modPath, version string) [16]byte {
	sum := sha256.Sum256([]byte(modPath + "\x00" + version))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

func (m *GoIndexMirror) capacityErr() error {
	return fmt.Errorf("%w (%d entries)", errGoIndexCapacity, m.maxEntries)
}

func (m *GoIndexMirror) lookup(key [16]byte) (time.Time, bool) {
	m.mu.Lock()
	ts, ok := m.entries[key]
	m.mu.Unlock()
	return ts, ok
}

func (m *GoIndexMirror) lookupState(key [16]byte) (ts time.Time, ok, overflowed, seeded bool) {
	m.mu.Lock()
	ts, ok = m.entries[key]
	overflowed = m.overflowed
	seeded = m.seeded
	m.mu.Unlock()
	return ts, ok, overflowed, seeded
}

func (m *GoIndexMirror) retentionDurLocked() time.Duration {
	return max(m.windowDur, m.retainDur)
}

func (m *GoIndexMirror) ingestPage(entries []goIndexEntry) (time.Time, error) {
	var newest time.Time
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return time.Time{}, errGoIndexClosed
	}
	if m.overflowed {
		return time.Time{}, m.capacityErr()
	}
	for _, e := range entries {
		ts := e.ts
		if err := m.recordEntryLocked(goIndexKey(e.Path, e.Version), ts); err != nil {
			return time.Time{}, err
		}
		if ts.After(newest) {
			newest = ts
		}
		if ts.After(m.lastTS) {
			m.lastTS = ts
		}
	}
	return newest, nil
}

func (m *GoIndexMirror) recordEntryLocked(k [16]byte, ts time.Time) error {
	if existing, ok := m.entries[k]; ok {
		if ts.Before(existing) {
			m.entries[k] = ts
		}
		return nil
	}
	if m.maxEntries > 0 && len(m.entries) >= m.maxEntries {
		if retain := m.retentionDurLocked(); retain > 0 {
			m.pruneOlderThanLocked(m.now().UTC().Add(-retain - time.Hour))
		}
		if len(m.entries) >= m.maxEntries {
			m.overflowed = true
			return m.capacityErr()
		}
	}
	m.entries[k] = ts
	return nil
}

func (m *GoIndexMirror) pruneOlderThanLocked(cutoff time.Time) {
	for k, ts := range m.entries {
		if ts.Before(cutoff) {
			delete(m.entries, k)
		}
	}
}

func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 || secs > 10 {
		return 0
	}
	return time.Duration(secs) * time.Second
}
