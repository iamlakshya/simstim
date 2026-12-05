package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func newEventsTestEngine(t *testing.T, hostsTOML string, watch func(context.Context, client.Host, api.EventsWatchArgs, func(api.WatchEvent) error) error) *Engine {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if hostsTOML != "" {
		if err := os.WriteFile(filepath.Join(cfgDir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := client.NewStore(client.Roots{
		ConfigDir: cfgDir,
		CacheDir:  filepath.Join(root, "cache"),
		StateDir:  filepath.Join(root, "state"),
		HomeDir:   root,
	})
	return New(Deps{Store: store, WatchHostEvents: watch})
}

func TestWatchEventsSnapshotMergesSortsAndToleratesPartialFailure(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	hostsTOML := `
[[host]]
name = "alpha"
ssh = "alpha"

[[host]]
name = "beta"
ssh = "beta"

[[host]]
name = "down"
ssh = "down"
`
	var wokeCount atomic.Int32
	eng := newEventsTestEngine(t, hostsTOML, func(ctx context.Context, h client.Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
		if client.WakeAllowed(ctx) {
			wokeCount.Add(1)
		}
		if args.Follow {
			t.Errorf("expected Follow=false for snapshot")
		}
		switch h.Name {
		case "alpha":
			_ = emit(api.WatchEvent{Host: "alpha", Time: t0.Add(2 * time.Second), Event: api.EventTurnDone, Session: "a2"})
			return emit(api.WatchEvent{Host: "alpha", Time: t0, Event: api.EventSandboxReady, Session: "a1"})
		case "beta":
			return emit(api.WatchEvent{Host: "beta", Time: t0.Add(1 * time.Second), Event: api.EventNeedsInput, Session: "b1"})
		default:
			return errors.New("unreachable")
		}
	})

	var reported []string
	got, err := eng.WatchEventsSnapshot(context.Background(), WatchEventsRequest{
		OnError: func(host string, _ error) {
			reported = append(reported, host)
		},
	})
	if err != nil {
		t.Fatalf("WatchEventsSnapshot(with OnError): %v", err)
	}
	if len(reported) != 1 || reported[0] != "down" {
		t.Fatalf("reported partial errors = %v, want [down]", reported)
	}
	if wokeCount.Load() != 0 {
		t.Fatalf("multi-host snapshot woke %d hosts, want 0", wokeCount.Load())
	}
	if len(got) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(got), got)
	}
	wantOrder := []string{"a1", "b1", "a2"}
	for i, want := range wantOrder {
		if got[i].Session != want {
			t.Errorf("got[%d].Session = %q, want %q", i, got[i].Session, want)
		}
	}

	// Without OnError, partial host failures must be returned rather than silently dropped.
	_, err = eng.WatchEventsSnapshot(context.Background(), WatchEventsRequest{})
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "events_partial_failed" || ee.Kind != client.KindFailed {
		t.Fatalf("WatchEventsSnapshot(without OnError) err = %v, want events_partial_failed", err)
	}
}

func TestWatchEventsSnapshotAllHostsFailReturnsError(t *testing.T) {
	hostsTOML := `
[[host]]
name = "alpha"
ssh = "alpha"
`
	boom := errors.New("ssh down")
	eng := newEventsTestEngine(t, hostsTOML, func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
		return boom
	})
	_, err := eng.WatchEventsSnapshot(context.Background(), WatchEventsRequest{Host: "alpha"})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestWatchEventsNoHostsReturnsTypedError(t *testing.T) {
	eng := newEventsTestEngine(t, "", nil)
	err := eng.WatchEvents(context.Background(), WatchEventsRequest{}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "no_hosts" || ee.Kind != client.KindFailed || ee.ExitCode() != 1 {
		t.Fatalf("WatchEvents err = %v, want engine.Error code=no_hosts kind=failed exit=1", err)
	}
	_, err = eng.ResolveWatchTarget(context.Background(), WatchEventsRequest{Follow: true})
	var targetErr *Error
	if !errors.As(err, &targetErr) || targetErr.Code != "no_hosts" || targetErr.Kind != client.KindFailed || targetErr.ExitCode() != 1 {
		t.Fatalf("ResolveWatchTarget err = %v, want engine.Error code=no_hosts kind=failed exit=1", err)
	}
}

func TestWatchEventsFollowSerialisesAndCancelsOnEmitError(t *testing.T) {
	hostsTOML := `
[[host]]
name = "alpha"
ssh = "alpha"

[[host]]
name = "beta"
ssh = "beta"
`
	var active atomic.Int32
	var maxConcurrent atomic.Int32
	ctxCancelled := make(chan string, 2)
	eng := newEventsTestEngine(t, hostsTOML, func(ctx context.Context, h client.Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
		if !args.Follow {
			t.Errorf("expected Follow=true")
		}
		if client.WakeAllowed(ctx) {
			t.Errorf("multi-host follow on %s should pass WithoutWake", h.Name)
		}
		if h.Name == "alpha" {
			return emit(api.WatchEvent{Host: "alpha", Event: api.EventTurnDone})
		}
		<-ctx.Done()
		ctxCancelled <- h.Name
		return ctx.Err()
	})

	emitBoom := errors.New("broken pipe")
	err := eng.WatchEvents(context.Background(), WatchEventsRequest{Follow: true}, func(_ api.WatchEvent) error {
		n := active.Add(1)
		for {
			cur := maxConcurrent.Load()
			if n <= cur || maxConcurrent.CompareAndSwap(cur, n) {
				break
			}
		}
		defer active.Add(-1)
		return emitBoom
	})
	if !errors.Is(err, emitBoom) {
		t.Fatalf("WatchEvents follow err = %v, want %v", err, emitBoom)
	}
	if maxConcurrent.Load() > 1 {
		t.Fatalf("emit called concurrently (%d times)", maxConcurrent.Load())
	}
	select {
	case who := <-ctxCancelled:
		if who != "beta" {
			t.Fatalf("cancelled host = %q, want beta", who)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sibling host stream was not cancelled after emit error")
	}
}

func TestWatchEventsFollowCleanContextCancel(t *testing.T) {
	hostsTOML := `
[[host]]
name = "alpha"
ssh = "alpha"

[[host]]
name = "beta"
ssh = "beta"
`
	started := make(chan struct{}, 2)
	var mu sync.Mutex
	var got []string
	eng := newEventsTestEngine(t, hostsTOML, func(ctx context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
		_ = emit(api.WatchEvent{Host: h.Name, Event: api.EventSandboxReady})
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- eng.WatchEvents(ctx, WatchEventsRequest{Follow: true}, func(ev api.WatchEvent) error {
			mu.Lock()
			got = append(got, ev.Host)
			mu.Unlock()
			return nil
		})
	}()
	for range 2 {
		<-started
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WatchEvents follow on cancel returned %v, want nil", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("got %v, want 2 events", got)
	}
}
