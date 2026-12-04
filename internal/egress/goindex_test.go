package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type goIndexRoundTripFunc func(*http.Request) (*http.Response, error)

func (f goIndexRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGoIndexMirrorCloseCancelsForegroundWalkAndRacesCleanly(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("close_cancels_and_joins_foreground_walk_without_repopulating", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		rt := goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			close(started)
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-release:
			}
			line := fmt.Sprintf(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":%q}`+"\n",
				now.Add(-time.Hour).Format(time.RFC3339Nano))
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(line)),
				Header:     make(http.Header),
			}, nil
		})
		m := NewGoIndexMirror(GoIndexOptions{
			Transport:       rt,
			Now:             func() time.Time { return now },
			LookupTimeout:   5 * time.Second,
			RefreshInterval: time.Hour,
		})

		checkDone := make(chan error, 1)
		go func() {
			_, _, err := m.Check(context.Background(), "example.com/a", "example.com/a", "v1.0.0", "v1.0.0", 24*time.Hour)
			checkDone <- err
		}()

		<-started
		m.Close()
		close(release)

		select {
		case err := <-checkDone:
			if err == nil {
				t.Fatal("expected foreground Check to fail when mirror closed")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("foreground Check did not exit after Close")
		}
		m.mu.Lock()
		n := len(m.entries)
		m.mu.Unlock()
		if n != 0 {
			t.Fatalf("entries repopulated after Close: len=%d, want 0", n)
		}
		// Second Close must be idempotent, and Check after Close fails cleanly.
		m.Close()
		if _, _, err := m.Check(context.Background(), "example.com/a", "example.com/a", "v1.0.0", "v1.0.0", 24*time.Hour); !errors.Is(err, errGoIndexClosed) {
			t.Fatalf("Check after Close err = %v, want errGoIndexClosed", err)
		}
	})

	t.Run("ensureSeeded_close_race_under_race_detector", func(t *testing.T) {
		line := fmt.Sprintf(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":%q}`+"\n",
			now.Add(-time.Hour).Format(time.RFC3339Nano))
		rt := goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(line)),
				Header:     make(http.Header),
			}, nil
		})
		for range 40 {
			m := NewGoIndexMirror(GoIndexOptions{
				Transport:       rt,
				Now:             func() time.Time { return now },
				LookupTimeout:   time.Second,
				RefreshInterval: 5 * time.Millisecond,
			})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _, _ = m.Check(context.Background(), "example.com/a", "example.com/a", "v1.0.0", "v1.0.0", 24*time.Hour)
			}()
			go func() {
				defer wg.Done()
				m.Close()
			}()
			wg.Wait()
			m.Close()
		}
	})
}

func TestGoIndexMirrorMalformedRecordAndOversizedPageFailClosed(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("malformed_json_line_fails_closed", func(t *testing.T) {
		var page strings.Builder
		for i := range goIndexPageLimit - 1 {
			ts := now.Add(-48*time.Hour + time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano)
			fmt.Fprintf(&page, `{"Path":"example.com/old%d","Version":"v1.0.0","Timestamp":%q}`+"\n", i, ts)
		}
		page.WriteString("{malformed json line\n")
		body := page.String()

		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "proxy.golang.org" {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header)}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		_, _, err := m.Check(context.Background(), "example.com/newpkg", "example.com/newpkg", "v0.1.0", "v0.1.0", 7*24*time.Hour)
		if err == nil || !strings.Contains(err.Error(), "parse go index record") {
			t.Fatalf("Check with malformed JSON line = %v, want parse error (fail closed)", err)
		}
	})

	t.Run("invalid_timestamp_fails_closed", func(t *testing.T) {
		body := `{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"not-a-timestamp"}` + "\n"
		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		_, _, err := m.Check(context.Background(), "example.com/a", "example.com/a", "v1.0.0", "v1.0.0", 7*24*time.Hour)
		if err == nil || !strings.Contains(err.Error(), "parse go index timestamp") {
			t.Fatalf("Check with invalid timestamp = %v, want timestamp parse error", err)
		}
	})

	t.Run("oversized_page_over_8mib_fails_closed", func(t *testing.T) {
		// Build a valid JSONL page exceeding maxGoIndexPageBytes (8 MiB).
		rec, _ := json.Marshal(goIndexEntry{
			Path:      "example.com/" + strings.Repeat("p", 4000),
			Version:   "v1.0.0",
			Timestamp: now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
		})
		line := string(rec) + "\n"
		reps := (maxGoIndexPageBytes / len(line)) + 2
		var sb strings.Builder
		sb.Grow(reps * len(line))
		for range reps {
			sb.WriteString(line)
		}
		bigBody := sb.String()

		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "proxy.golang.org" {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header)}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(bigBody)), Header: make(http.Header)}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		_, _, err := m.Check(context.Background(), "example.com/newpkg", "example.com/newpkg", "v0.1.0", "v0.1.0", 7*24*time.Hour)
		if err == nil || !strings.Contains(err.Error(), "exceeded") {
			t.Fatalf("Check with oversized page = %v, want byte limit error (fail closed)", err)
		}
	})

	t.Run("refreshOnce_reports_walk_error_prunes_stale_and_preserves_windowStart", func(t *testing.T) {
		var reportedErr error
		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
			OnRefreshError:  func(err error) { reportedErr = err },
		})
		defer m.Close()

		origStart := now.Add(-48 * time.Hour)
		staleKey := goIndexKey("example.com/stale", "v0.1.0")
		freshKey := goIndexKey("example.com/fresh", "v0.2.0")
		m.mu.Lock()
		m.seeded = true
		m.windowStart = origStart
		m.windowDur = 24 * time.Hour
		m.lastTS = now.Add(-time.Hour)
		m.entries[staleKey] = now.Add(-30 * time.Hour) // older than windowDur + 1h
		m.entries[freshKey] = now.Add(-2 * time.Hour)
		m.mu.Unlock()

		m.refreshOnce(context.Background())

		m.mu.Lock()
		gotStart := m.windowStart
		_, hasStale := m.entries[staleKey]
		_, hasFresh := m.entries[freshKey]
		m.mu.Unlock()
		if reportedErr == nil {
			t.Fatal("expected refreshOnce to report walk error via OnRefreshError")
		}
		if !gotStart.Equal(origStart) {
			t.Fatalf("windowStart advanced on failed refresh: got %v, want %v", gotStart, origStart)
		}
		if hasStale {
			t.Fatal("failed refresh did not prune expired entries past windowDur+1h")
		}
		if !hasFresh {
			t.Fatal("failed refresh wrongly pruned live entry inside retention window")
		}
	})
}

func TestGoIndexMirrorSerializedSeedPruningAndTruncation(t *testing.T) {
	var curNow atomic.Int64
	baseNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	curNow.Store(baseNow.UnixNano())
	nowFn := func() time.Time { return time.Unix(0, curNow.Load()).UTC() }

	var seedHits atomic.Int64
	seedStarted := make(chan struct{})
	releaseSeed := make(chan struct{})
	var seedOnce sync.Once

	idxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/index" {
			n := seedHits.Add(1)
			if n == 1 {
				seedOnce.Do(func() { close(seedStarted) })
				<-releaseSeed
				_, _ = fmt.Fprintf(w, `{"Path":"example.com/recent","Version":"v1.0.0","Timestamp":"%s"}`+"\n",
					baseNow.Add(-24*time.Hour).Format(time.RFC3339Nano))
				return
			}
			// Subsequent refreshes return no new entries.
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer idxSrv.Close()

	m := NewGoIndexMirror(GoIndexOptions{
		Transport:       idxSrv.Client().Transport,
		IndexBaseURL:    idxSrv.URL,
		ProxyBaseURL:    idxSrv.URL,
		Now:             nowFn,
		LookupTimeout:   5 * time.Second,
		RefreshInterval: time.Hour,
	})
	defer m.Close()

	// 1. Concurrent first Go downloads serialize seeding -> exactly 1 index walk.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, tooYoung, err := m.Check(ctx, "example.com/recent", "example.com/recent", "v1.0.0", "v1.0.0", 7*24*time.Hour)
			if err != nil {
				errs <- err
				return
			}
			if !tooYoung {
				errs <- fmt.Errorf("expected tooYoung=true for 1-day-old module")
			}
		}()
	}
	select {
	case <-seedStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial seed request")
	}
	time.Sleep(50 * time.Millisecond)
	close(releaseSeed)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Check error: %v", err)
	}
	if got := seedHits.Load(); got != 1 {
		t.Fatalf("concurrent seed hits = %d, want 1", got)
	}

	// 2. Advancing now by 10 days and running refreshOnce prunes expired entries
	// and advances windowStart.
	key := goIndexKey("example.com/recent", "v1.0.0")
	if _, ok := m.lookup(key); !ok {
		t.Fatal("expected example.com/recent to be present before pruning")
	}
	later := baseNow.Add(10 * 24 * time.Hour)
	curNow.Store(later.UnixNano())
	m.refreshOnce(context.Background())
	if _, ok := m.lookup(key); ok {
		t.Fatal("expected expired Go index entry to be pruned after now advanced by 10 days")
	}
	m.mu.Lock()
	ws := m.windowStart
	m.mu.Unlock()
	if wantWS := later.Add(-7 * 24 * time.Hour); !ws.Equal(wantWS) {
		t.Fatalf("windowStart after refreshOnce = %v, want %v", ws, wantWS)
	}

	// 3. Exhausting maxPages returns an explicit truncation error and does not mark seeded.
	var pageNum atomic.Int64
	truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := pageNum.Add(1)
		t0 := baseNow.Add(time.Duration(p) * time.Minute)
		for i := range goIndexPageLimit {
			_, _ = fmt.Fprintf(w, `{"Path":"example.com/p%d/m%d","Version":"v1.0.0","Timestamp":"%s"}`+"\n",
				p, i, t0.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano))
		}
	}))
	defer truncSrv.Close()

	mTrunc := NewGoIndexMirror(GoIndexOptions{
		Transport:     truncSrv.Client().Transport,
		IndexBaseURL:  truncSrv.URL,
		ProxyBaseURL:  truncSrv.URL,
		Now:           func() time.Time { return baseNow },
		LookupTimeout: 5 * time.Second,
	})
	mTrunc.maxSeedPages = 2
	defer mTrunc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mTrunc.ensureSeeded(ctx, 7*24*time.Hour); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("ensureSeeded on truncated feed = %v, want truncation error", err)
	}
	mTrunc.mu.Lock()
	wasSeeded := mTrunc.seeded
	mTrunc.mu.Unlock()
	if wasSeeded {
		t.Fatal("mirror marked seeded=true despite hitting maxPages truncation")
	}
}

// Regression tests for T0656 #10 (stalled full page fails closed, cancellation
// and Close not misclassified as catch-up timeout) and R2-7a-codex #10 (hard
// entry cap fails closed).
func TestGoIndexMirrorStalledPageCancelAndEntryCap(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("full page with non-advancing timestamp fails closed", func(t *testing.T) {
		var body strings.Builder
		ts := now.Add(-2 * time.Hour).Format(time.RFC3339Nano)
		for i := range goIndexPageLimit {
			_, _ = fmt.Fprintf(&body, `{"Path":"example.com/same/m%d","Version":"v1.0.0","Timestamp":"%s"}`+"\n", i, ts)
		}
		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body.String())),
					Header:     make(http.Header),
				}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		err := m.walkFrom(context.Background(), now.Add(-time.Hour), 3)
		if err == nil || !strings.Contains(err.Error(), "stalled") {
			t.Fatalf("walkFrom stalled full page = %v, want stalled error", err)
		}
	})

	t.Run("waitForIndexPass distinguishes caller cancel and Close from catch-up timeout", func(t *testing.T) {
		oldTS := now.Add(-time.Hour).Format(time.RFC3339Nano)
		makeMirror := func() *GoIndexMirror {
			return NewGoIndexMirror(GoIndexOptions{
				Transport: goIndexRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"` + oldTS + `"}` + "\n")),
						Header:     make(http.Header),
					}, nil
				}),
				Now:             func() time.Time { return now },
				WaitTimeout:     5 * time.Second,
				PollInterval:    20 * time.Millisecond,
				RefreshInterval: time.Hour,
			})
		}

		// Caller cancel -> context.Canceled (not errGoIndexCatchUpTimeout).
		m1 := makeMirror()
		defer m1.Close()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(40*time.Millisecond, cancel)
		err := m1.waitForIndexPass(ctx, goIndexKey("example.com/missing", "v1.0.0"), now, time.Hour)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitForIndexPass on cancel = %v, want context.Canceled", err)
		}

		// Mirror Close -> errGoIndexClosed (not errGoIndexCatchUpTimeout).
		m2 := makeMirror()
		wctx, finish, ok := m2.beginWork(context.Background())
		if !ok {
			t.Fatal("beginWork failed")
		}
		errCh := make(chan error, 1)
		go func() {
			defer finish()
			errCh <- m2.waitForIndexPass(wctx, goIndexKey("example.com/missing", "v1.0.0"), now, time.Hour)
		}()
		time.Sleep(40 * time.Millisecond)
		m2.Close()
		if err := <-errCh; !errors.Is(err, errGoIndexClosed) {
			t.Fatalf("waitForIndexPass on Close = %v, want errGoIndexClosed", err)
		}
	})

	t.Run("entry cap bounds map and fails closed", func(t *testing.T) {
		var body strings.Builder
		for i := range 6 {
			_, _ = fmt.Fprintf(&body, `{"Path":"example.com/cap/m%d","Version":"v1.0.0","Timestamp":"%s"}`+"\n",
				i, now.Add(-time.Duration(10-i)*time.Minute).Format(time.RFC3339Nano))
		}
		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body.String())),
					Header:     make(http.Header),
				}, nil
			}),
			Now:             func() time.Time { return now },
			MaxEntries:      4,
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		_, _, err := m.Check(context.Background(), "example.com/cap/m0", "example.com/cap/m0", "v1.0.0", "v1.0.0", time.Hour)
		if !errors.Is(err, errGoIndexCapacity) {
			t.Fatalf("Check exceeding MaxEntries = %v, want errGoIndexCapacity", err)
		}
		m.mu.Lock()
		gotLen := len(m.entries)
		m.mu.Unlock()
		if gotLen > 4 {
			t.Fatalf("entries map grew to %d, want <= 4", gotLen)
		}
	})
}

func TestGoIndexMirrorOverflowNeverAdvancesLastTSOrFailsOpen(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var curNow atomic.Int64
	curNow.Store(baseNow.UnixNano())

	seedT0 := baseNow.Add(-10 * time.Minute)
	seedT1 := baseNow.Add(-9 * time.Minute)
	droppedTS := baseNow.Add(time.Second)

	probeReached := make(chan struct{})
	releaseProbe := make(chan struct{})
	var (
		indexPhase atomic.Int32
		indexHits  atomic.Int64
		refreshErr atomic.Int64
	)

	rt := goIndexRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".info"):
			close(probeReached)
			<-releaseProbe
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"Version":"v1.0.0","Time":"2020-01-01T00:00:00Z"}`)),
				Header:     make(http.Header),
			}, nil
		case r.URL.Path == "/index":
			indexHits.Add(1)
			var body string
			switch indexPhase.Load() {
			case 0:
				body = fmt.Sprintf(
					"{\"Path\":\"example.com/a\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n{\"Path\":\"example.com/b\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n",
					seedT0.Format(time.RFC3339Nano),
					seedT1.Format(time.RFC3339Nano),
				)
			case 1:
				body = fmt.Sprintf(
					"{\"Path\":\"example.com/fresh\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n",
					droppedTS.Format(time.RFC3339Nano),
				)
			default:
				body = ""
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("not found")),
				Header:     make(http.Header),
			}, nil
		}
	})

	m := NewGoIndexMirror(GoIndexOptions{
		Transport:       rt,
		Now:             func() time.Time { return time.Unix(0, curNow.Load()).UTC() },
		MaxEntries:      2,
		LookupTimeout:   5 * time.Second,
		WaitTimeout:     5 * time.Second,
		PollInterval:    10 * time.Millisecond,
		RefreshInterval: time.Hour,
		OnRefreshError: func(err error) {
			if errors.Is(err, errGoIndexCapacity) {
				refreshErr.Add(1)
			}
		},
	})
	defer m.Close()

	// 1. Seed mirror to exact capacity (2 entries, lastTS == seedT1).
	if err := m.ensureSeeded(context.Background(), time.Hour); err != nil {
		t.Fatalf("ensureSeeded: %v", err)
	}
	indexPhase.Store(1)

	// 2. Start Check for an uncached fresh module; pause it inside probeProxyInfo
	// (after ensureSeeded succeeded, before waitForIndexPass runs).
	type checkRes struct {
		tooYoung bool
		err      error
	}
	resCh := make(chan checkRes, 1)
	go func() {
		_, ty, err := m.Check(context.Background(), "example.com/fresh", "example.com/fresh", "v1.0.0", "v1.0.0", time.Hour)
		resCh <- checkRes{tooYoung: ty, err: err}
	}()

	select {
	case <-probeReached:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for probeProxyInfo")
	}

	// 3. Overflow via refreshOnce with a page whose dropped entry is at droppedTS > fetchTime.
	m.refreshOnce(context.Background())

	m.mu.Lock()
	gotLastTS := m.lastTS
	gotOverflowed := m.overflowed
	m.mu.Unlock()
	if !gotOverflowed {
		t.Fatal("expected mirror.overflowed = true after capacity overflow")
	}
	if !gotLastTS.Equal(seedT1) {
		t.Fatalf("lastTS advanced past dropped entry: got %v, want %v", gotLastTS, seedT1)
	}
	if got := refreshErr.Load(); got != 1 {
		t.Fatalf("OnRefreshError capacity count = %d, want 1", got)
	}

	// 4. Subsequent refreshOnce while overflowed must skip walkFrom and not
	// repeat OnRefreshError.
	hitsAfterOverflow := indexHits.Load()
	m.refreshOnce(context.Background())
	if got := indexHits.Load(); got != hitsAfterOverflow {
		t.Fatalf("refreshOnce while overflowed fetched /index (%d -> %d)", hitsAfterOverflow, got)
	}
	if got := refreshErr.Load(); got != 1 {
		t.Fatalf("refreshOnce while overflowed repeated OnRefreshError (%d)", got)
	}

	// 5. Release probeProxyInfo with empty /index tail; Check must fail closed
	// with errGoIndexCapacity rather than failing open.
	indexPhase.Store(2)
	close(releaseProbe)
	select {
	case res := <-resCh:
		if !errors.Is(res.err, errGoIndexCapacity) {
			t.Fatalf("Check after concurrent overflow = (tooYoung=%v, err=%v), want errGoIndexCapacity", res.tooYoung, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Check to finish")
	}

	// 6. Advancing now past windowDur + 1h still prunes stale entries during refreshOnce.
	curNow.Store(baseNow.Add(3 * time.Hour).UnixNano())
	m.refreshOnce(context.Background())
	m.mu.Lock()
	remaining := len(m.entries)
	m.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("stale entries remaining after overflowed refreshOnce prune = %d, want 0", remaining)
	}
}

func TestGoIndexMirrorExpandedWindowRetainsEntries(t *testing.T) {
	baseNow := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

	t.Run("capacity pruning respects reserved expanded window", func(t *testing.T) {
		var phase atomic.Int32
		rt := goIndexRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(r.URL.Path, ".info"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"Version":"v1.0.0"}`)),
					Header:     make(http.Header),
				}, nil
			case r.URL.Path == "/index":
				var body string
				if phase.Load() == 0 {
					t1 := baseNow.Add(-2 * time.Hour).Format(time.RFC3339Nano)
					t2 := baseNow.Add(-1 * time.Hour).Format(time.RFC3339Nano)
					body = fmt.Sprintf(
						"{\"Path\":\"example.com/recent1\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n"+
							"{\"Path\":\"example.com/recent2\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n",
						t1, t2,
					)
				} else {
					tOld1 := baseNow.Add(-48 * time.Hour).Format(time.RFC3339Nano)
					tOld2 := baseNow.Add(-47 * time.Hour).Format(time.RFC3339Nano)
					tOld3 := baseNow.Add(-46 * time.Hour).Format(time.RFC3339Nano)
					body = fmt.Sprintf(
						"{\"Path\":\"example.com/target\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n"+
							"{\"Path\":\"example.com/old2\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n"+
							"{\"Path\":\"example.com/old3\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n",
						tOld1, tOld2, tOld3,
					)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     make(http.Header),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Header:     make(http.Header),
				}, nil
			}
		})

		m := NewGoIndexMirror(GoIndexOptions{
			Transport:       rt,
			Now:             func() time.Time { return baseNow },
			MaxEntries:      4,
			LookupTimeout:   5 * time.Second,
			WaitTimeout:     2 * time.Second,
			PollInterval:    10 * time.Millisecond,
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		// Seed 24h window with 2 entries.
		if err := m.ensureSeeded(context.Background(), 24*time.Hour); err != nil {
			t.Fatalf("seed 24h: %v", err)
		}
		phase.Store(1)

		// Expanding to 72h adds 3 entries at ~48h ago (total 5 > MaxEntries=4).
		// None of the 48h-old entries may be pruned against the old 24h window;
		// Check must fail closed with errGoIndexCapacity and must not publish 72h.
		_, tooYoung, err := m.Check(context.Background(), "example.com/target", "example.com/target", "v1.0.0", "v1.0.0", 72*time.Hour)
		if !errors.Is(err, errGoIndexCapacity) {
			t.Fatalf("Check(72h) = (tooYoung=%v, err=%v), want errGoIndexCapacity", tooYoung, err)
		}
		m.mu.Lock()
		gotDur := m.windowDur
		m.mu.Unlock()
		if gotDur != 24*time.Hour {
			t.Fatalf("windowDur = %v after failed expansion, want 24h", gotDur)
		}
	})

	t.Run("refreshOnce during expansion does not prune newly fetched entries", func(t *testing.T) {
		var phase atomic.Int32
		page1Ingested := make(chan struct{})
		releasePage2 := make(chan struct{})
		var pageCalls atomic.Int32

		rt := goIndexRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/index" {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Header:     make(http.Header),
				}, nil
			}
			var body string
			switch phase.Load() {
			case 0:
				t1 := baseNow.Add(-2 * time.Hour).Format(time.RFC3339Nano)
				body = fmt.Sprintf("{\"Path\":\"example.com/recent\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n", t1)
			case 1:
				n := pageCalls.Add(1)
				if n == 1 {
					// Return a full 2000-entry page so walkFrom loops to page 2,
					// letting refreshOnce fire mid-expansion after page 1 is ingested.
					var b strings.Builder
					startTS := baseNow.Add(-48 * time.Hour)
					fmt.Fprintf(&b, "{\"Path\":\"example.com/target\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n", startTS.Format(time.RFC3339Nano))
					for i := 1; i < goIndexPageLimit; i++ {
						ts := startTS.Add(time.Duration(i) * time.Millisecond)
						fmt.Fprintf(&b, "{\"Path\":\"example.com/p%d\",\"Version\":\"v1.0.0\",\"Timestamp\":%q}\n", i, ts.Format(time.RFC3339Nano))
					}
					body = b.String()
				} else if n == 2 {
					close(page1Ingested)
					<-releasePage2
					body = ""
				} else {
					// refreshOnce incremental fetch
					body = ""
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		})

		m := NewGoIndexMirror(GoIndexOptions{
			Transport:       rt,
			Now:             func() time.Time { return baseNow },
			MaxEntries:      10_000,
			LookupTimeout:   5 * time.Second,
			WaitTimeout:     2 * time.Second,
			PollInterval:    10 * time.Millisecond,
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		if err := m.ensureSeeded(context.Background(), 24*time.Hour); err != nil {
			t.Fatalf("seed 24h: %v", err)
		}
		phase.Store(1)

		seedErr := make(chan error, 1)
		go func() {
			seedErr <- m.ensureSeeded(context.Background(), 72*time.Hour)
		}()

		select {
		case <-page1Ingested:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for expansion page 1")
		}

		// Background refresh fires mid-expansion; it must not prune the 48h-old target entry.
		m.refreshOnce(context.Background())
		close(releasePage2)

		if err := <-seedErr; err != nil {
			t.Fatalf("ensureSeeded(72h): %v", err)
		}
		_, tooYoung, err := m.Check(context.Background(), "example.com/target", "example.com/target", "v1.0.0", "v1.0.0", 72*time.Hour)
		if err != nil || !tooYoung {
			t.Fatalf("Check(72h) after concurrent refreshOnce = (tooYoung=%v, err=%v), want (true, nil)", tooYoung, err)
		}
	})
}
