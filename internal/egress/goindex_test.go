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

	t.Run("refreshOnce_records_walk_error_and_preserves_windowStart", func(t *testing.T) {
		m := NewGoIndexMirror(GoIndexOptions{
			Transport: goIndexRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}),
			Now:             func() time.Time { return now },
			RefreshInterval: time.Hour,
		})
		defer m.Close()

		origStart := now.Add(-48 * time.Hour)
		m.mu.Lock()
		m.seeded = true
		m.windowStart = origStart
		m.windowDur = 24 * time.Hour
		m.lastTS = now.Add(-time.Hour)
		m.mu.Unlock()

		m.refreshOnce(context.Background())

		m.mu.Lock()
		gotErr := m.lastRefreshErr
		gotStart := m.windowStart
		m.mu.Unlock()
		if gotErr == nil {
			t.Fatal("expected refreshOnce to record walk error in lastRefreshErr")
		}
		if !gotStart.Equal(origStart) {
			t.Fatalf("windowStart advanced on failed refresh: got %v, want %v", gotStart, origStart)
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
