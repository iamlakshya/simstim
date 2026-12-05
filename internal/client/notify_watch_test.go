package client_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestWatchEventsReconnectAndDynamicHostRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu       sync.Mutex
		attempts = map[string]int{}
		hosts    = []client.Host{{Name: "alpha", SSH: "me@alpha"}}
		gotEvs   []api.WatchEvent
		errHosts []string
	)
	gotSecondHost := make(chan struct{})
	var secondOnce sync.Once
	var alphaRemoved atomic.Bool

	done := make(chan error, 1)
	go func() {
		done <- client.WatchEventsReconnect(ctx, client.NotifyWatchOptions{
			Hosts: []client.Host{{Name: "alpha", SSH: "me@alpha"}},
			LoadHosts: func() ([]client.Host, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]client.Host(nil), hosts...), nil
			},
			InitialBackoff: 5 * time.Millisecond,
			MaxBackoff:     20 * time.Millisecond,
			RefreshEvery:   15 * time.Millisecond,
			Watch: func(wctx context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
				mu.Lock()
				attempts[h.Name]++
				n := attempts[h.Name]
				mu.Unlock()

				// Fail first attempt on alpha to prove reconnect with backoff.
				if h.Name == "alpha" && n == 1 {
					return errors.New("temporary disconnect")
				}
				if err := emit(api.WatchEvent{Event: api.EventNeedsInput, Host: h.Name, Session: "s-" + h.Name, Name: h.Name}); err != nil {
					return err
				}
				if h.Name == "alpha" && n == 2 {
					// Swap host list to remove alpha and add beta.
					mu.Lock()
					hosts = []client.Host{{Name: "beta", SSH: "me@beta"}}
					mu.Unlock()
				}
				if h.Name == "beta" {
					secondOnce.Do(func() { close(gotSecondHost) })
				}
				<-wctx.Done()
				if h.Name == "alpha" {
					alphaRemoved.Store(true)
				}
				return wctx.Err()
			},
			OnEvent: func(ev api.WatchEvent) error {
				mu.Lock()
				gotEvs = append(gotEvs, ev)
				mu.Unlock()
				return nil
			},
			OnError: func(host string, _ error) {
				mu.Lock()
				errHosts = append(errHosts, host)
				mu.Unlock()
			},
		})
	}()

	select {
	case <-gotSecondHost:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for dynamic host beta to connect")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WatchEventsReconnect returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WatchEventsReconnect did not stop cleanly on cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	if attempts["alpha"] < 2 {
		t.Fatalf("alpha attempts = %d, want >= 2 (reconnect after error)", attempts["alpha"])
	}
	if len(errHosts) != 1 || errHosts[0] != "alpha" {
		t.Fatalf("errHosts = %v, want [alpha]", errHosts)
	}
	if !alphaRemoved.Load() {
		t.Fatal("removed host alpha watcher was not cancelled")
	}
	if len(gotEvs) < 2 {
		t.Fatalf("got %d events, want events from both alpha and beta", len(gotEvs))
	}
}

func TestWatchEventsReconnectSingleHostNeverWakes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seen := make(chan bool, 1)
	done := make(chan error, 1)
	go func() {
		done <- client.WatchEventsReconnect(ctx, client.NotifyWatchOptions{
			Hosts:          []client.Host{{Name: "cloud-box", SSH: "me@cloud-box"}},
			SingleHost:     true,
			InitialBackoff: 5 * time.Millisecond,
			Watch: func(wctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
				select {
				case seen <- client.WakeAllowed(wctx):
				default:
				}
				<-wctx.Done()
				return wctx.Err()
			},
		})
	}()

	select {
	case allowed := <-seen:
		if allowed {
			t.Fatal("SingleHost WatchEventsReconnect passed wake-enabled context, want WithoutWake")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for single-host Watch call")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WatchEventsReconnect returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WatchEventsReconnect did not stop cleanly on cancel")
	}
}
