package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

func TestEventStreamCloseIdempotent(t *testing.T) {
	var unwatchCalls atomic.Int32
	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "events.watch":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": schema.APIEventsWatchResult{
					V:              1,
					Following:      true,
					SubscriptionID: "sub-idem",
				},
			})
		case "events.unwatch":
			unwatchCalls.Add(1)
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": schema.APIEventsUnwatchResult{
					V:              1,
					SubscriptionID: "sub-idem",
					Stopped:        true,
				},
			})
		}
	})

	stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}
	if err := stream.Close(context.Background()); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := stream.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := unwatchCalls.Load(); got != 1 {
		t.Fatalf("events.unwatch calls = %d, want 1", got)
	}
}

func TestEventStreamCloseCancelledContextAndRetry(t *testing.T) {
	t.Run("cancelled_and_nil_ctx_still_unwatch", func(t *testing.T) {
		var unwatchIDs []string
		var mu sync.Mutex
		var seq atomic.Int32
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				id := "sub-" + string('a'+seq.Add(1)-1)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: id},
				})
			case "events.unwatch":
				var p schema.APIEventsUnwatchParams
				_ = json.Unmarshal(req.Params, &p)
				mu.Lock()
				unwatchIDs = append(unwatchIDs, p.SubscriptionID)
				mu.Unlock()
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: p.SubscriptionID, Stopped: true},
				})
			}
		})

		s1, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := s1.Close(canceledCtx); err != nil {
			t.Fatalf("Close(canceledCtx): %v", err)
		}

		s2, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s2.Close(nil); err != nil { //nolint:staticcheck // deliberately testing nil ctx fallback
			t.Fatalf("Close(nil): %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(unwatchIDs) != 2 {
			t.Fatalf("unwatchIDs = %v, want 2 unwatch calls", unwatchIDs)
		}
	})

	t.Run("retry_after_transient_unwatch_timeout", func(t *testing.T) {
		var attempts atomic.Int32
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-retry"},
				})
			case "events.unwatch":
				n := attempts.Add(1)
				if n == 1 {
					// Drop first response so caller's short timeout expires.
					return
				}
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: "sub-retry", Stopped: true},
				})
			}
		})

		stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := stream.Close(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first Close = %v, want context.DeadlineExceeded", err)
		}
		if err := stream.Close(context.Background()); err != nil {
			t.Fatalf("retry Close = %v, want nil", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("unwatch attempts = %d, want 2", got)
		}
	})

	t.Run("concurrent_close_honours_deadline_behind_stalled_close", func(t *testing.T) {
		unwatchEntered := make(chan struct{}, 1)
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-stall"},
				})
			case "events.unwatch":
				select {
				case unwatchEntered <- struct{}{}:
				default:
				}
				// Intentionally drop response to simulate a stalled server.
			}
		})

		stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}

		bgErr := make(chan error, 1)
		go func() {
			bgErr <- stream.Close(context.Background())
		}()
		select {
		case <-unwatchEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("first Close never sent events.unwatch")
		}

		shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := stream.Close(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second Close(shortCtx) = %v, want context.DeadlineExceeded", err)
		}

		// Closing the client wakes the first Close promptly too.
		_ = cl.Close()
		select {
		case <-bgErr:
		case <-time.After(2 * time.Second):
			t.Fatal("first Close(context.Background()) did not return after Client.Close")
		}
	})
}

func TestEventStreamCloseAndEventsClosedNoDeadlock(t *testing.T) {
	t.Parallel()
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()

	var writeMu sync.Mutex
	send := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		b = append(b, '\n')
		writeMu.Lock()
		_, _ = sToCW.Write(b)
		writeMu.Unlock()
	}

	unwatchSeen := make(chan json.RawMessage, 16)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer sToCW.Close()
		sc := bufio.NewScanner(cToSR)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": schema.APIEventsWatchResult{
						V:              1,
						Following:      true,
						SubscriptionID: "sub-race",
					},
				})
			case "events.unwatch":
				// Emit events.closed right as Close holds unwatchMu awaiting the
				// events.unwatch reply. Before the atomic remoteClosed fix, this
				// deadlocked readLoop on unwatchMu permanently.
				send(map[string]any{
					"jsonrpc": "2.0",
					"method":  "events.closed",
					"params": schema.APIEventClosedNotification{
						V:              1,
						SubscriptionID: "sub-race",
					},
				})
				unwatchSeen <- req.ID
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": schema.APIEventsUnwatchResult{
						V:              1,
						SubscriptionID: "sub-race",
						Stopped:        true,
					},
				})
			}
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		_ = cToSR.Close()
		<-serverDone
	})

	stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}

	// Race Close(context.Background()) with server-side events.closed.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- stream.Close(context.Background())
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("stream.Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream.Close deadlocked with events.closed")
	}
	select {
	case <-unwatchSeen:
	case <-time.After(time.Second):
		t.Fatal("expected events.unwatch request on wire")
	}
}
