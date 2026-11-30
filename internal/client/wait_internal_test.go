package client

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestWaitSessionDoesNotRunBeforeWaitWhenStreamFails(t *testing.T) {
	origWatch := watchWaitEvents
	origFetch := fetchWaitSession
	t.Cleanup(func() {
		watchWaitEvents = origWatch
		fetchWaitSession = origFetch
	})

	streamErr := &UserError{Msg: "cannot open events.watch", Hint: "Try again.", Code: "unreachable"}
	watchWaitEvents = func(context.Context, Host, api.EventsWatchArgs, func(), func(api.WatchEvent) error) error {
		return streamErr
	}
	fetchWaitSession = func(context.Context, *Conn, string) (Session, bool, error) {
		t.Error("fetchWaitSession should not be called after pre-ready stream failure")
		return Session{}, false, nil
	}

	h := Host{Name: "box"}
	conn := &Conn{Host: h, Features: []string{api.FeatureEvents}}
	for i := range 50 {
		var beforeCalled atomic.Bool
		_, err := WaitSession(context.Background(), h, conn, "sess2345", WaitOptions{
			Target:    WaitIdle,
			Timeout:   2 * time.Second,
			AfterSend: true,
			BeforeWait: func(context.Context) error {
				beforeCalled.Store(true)
				return nil
			},
		})
		if !errors.Is(err, streamErr) {
			t.Fatalf("iter %d: WaitSession error = %v, want %v", i, err, streamErr)
		}
		if beforeCalled.Load() {
			t.Fatalf("iter %d: BeforeWait was called even though events.watch failed to open", i)
		}
	}
}

func TestWaitSessionTimeoutUsesUpdatedStateFromNonMatchingEvents(t *testing.T) {
	origWatch := watchWaitEvents
	origFetch := fetchWaitSession
	t.Cleanup(func() {
		watchWaitEvents = origWatch
		fetchWaitSession = origFetch
	})

	h := Host{Name: "box"}
	conn := &Conn{Host: h, Features: []string{api.FeatureEvents}}

	cases := []struct {
		name      string
		ev        api.WatchEvent
		wantStill string
	}{
		{
			name:      "working",
			ev:        api.WatchEvent{Event: api.EventStateChanged, Session: "sess2345", State: api.StateWorking},
			wantStill: "(still working)",
		},
		{
			name:      "needs_input",
			ev:        api.WatchEvent{Event: api.EventNeedsInput, Session: "sess2345"},
			wantStill: "(still needs_input)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sent := make(chan struct{})
			watchWaitEvents = func(ctx context.Context, _ Host, _ api.EventsWatchArgs, onReady func(), emit func(api.WatchEvent) error) error {
				onReady()
				select {
				case <-sent:
				case <-ctx.Done():
					return ctx.Err()
				}
				if err := emit(tc.ev); err != nil {
					return err
				}
				<-ctx.Done()
				return ctx.Err()
			}
			fetchWaitSession = func(context.Context, *Conn, string) (Session, bool, error) {
				// Simulate post-send fetch still observing pre-send idle state.
				return Session{ID: "sess2345", Name: "app", Alive: true, State: api.StateIdle}, true, nil
			}

			_, err := WaitSession(context.Background(), h, conn, "sess2345", WaitOptions{
				Target:    WaitIdle,
				Timeout:   120 * time.Millisecond,
				AfterSend: true,
				BeforeWait: func(context.Context) error {
					close(sent)
					return nil
				},
			})
			var ue *UserError
			if !errors.As(err, &ue) || ue.Kind != KindTimeout || ue.Code != "wait_timeout" {
				t.Fatalf("WaitSession = %#v, want KindTimeout wait_timeout", err)
			}
			if !strings.Contains(ue.Msg, tc.wantStill) {
				t.Fatalf("timeout message = %q, want %q", ue.Msg, tc.wantStill)
			}
		})
	}

	t.Run("sandbox_error_checks_removal", func(t *testing.T) {
		var calls atomic.Int32
		watchWaitEvents = func(ctx context.Context, _ Host, _ api.EventsWatchArgs, onReady func(), emit func(api.WatchEvent) error) error {
			onReady()
			if err := emit(api.WatchEvent{Event: api.EventSandboxError, Session: "sess2345"}); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}
		fetchWaitSession = func(context.Context, *Conn, string) (Session, bool, error) {
			if calls.Add(1) == 1 {
				return Session{ID: "sess2345", Name: "app", Alive: true, State: api.StateWorking}, true, nil
			}
			return Session{}, false, nil
		}

		_, err := WaitSession(context.Background(), h, conn, "sess2345", WaitOptions{
			Target:  WaitIdle,
			Timeout: 2 * time.Second,
		})
		var ue *UserError
		if !errors.As(err, &ue) || ue.Kind != KindNotFound || ue.Code != "not_found" {
			t.Fatalf("WaitSession(sandbox_error -> gone) = %#v, want KindNotFound not_found", err)
		}
	})
}
