package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

func TestWatchEventsImmediateBurstAndOverflow(t *testing.T) {
	t.Run("immediate burst after watch response loses zero events", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			if req.Method != "events.watch" {
				return
			}
			send(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-burst"},
			})
			for i := range 10 {
				send(map[string]any{
					"jsonrpc": "2.0", "method": "events.event",
					"params": schema.APIEventNotification{
						V: 1, SubscriptionID: "sub-burst",
						Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: fmt.Sprintf("s%d", i)},
					},
				})
			}
		})

		stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{
			APIEventsWatchParams: schema.APIEventsWatchParams{Host: "box"},
		})
		if err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		for i := range 10 {
			ev, err := stream.Next(context.Background())
			if err != nil {
				t.Fatalf("event %d: %v", i, err)
			}
			want := fmt.Sprintf("s%d", i)
			if ev.Session != want {
				t.Fatalf("event %d session = %q, want %q", i, ev.Session, want)
			}
		}
	})

	t.Run("buffer overflow closes stream without deadlocking other RPCs", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-full"},
				})
				for i := range 5 {
					send(map[string]any{
						"jsonrpc": "2.0", "method": "events.event",
						"params": schema.APIEventNotification{
							V: 1, SubscriptionID: "sub-full",
							Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: fmt.Sprintf("s%d", i)},
						},
					})
				}
			case "api.discover":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIDiscoverResult{V: 1, APILevel: 1, APICompatible: 1},
				})
			}
		})

		ctx := context.Background()
		stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
			APIEventsWatchParams: schema.APIEventsWatchParams{Host: "box"},
			BufferSize:           2,
		})
		if err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		// Other RPCs must continue working even while the slow consumer has not drained stream.
		if _, err := cl.Discover(ctx); err != nil {
			t.Fatalf("Discover during stream overflow failed: %v", err)
		}
		// Drain the 2 buffered events, then Next must report ErrStreamOverflow.
		for range 2 {
			if _, err := stream.Next(ctx); err != nil {
				t.Fatalf("expected buffered event before overflow, got %v", err)
			}
		}
		if _, err := stream.Next(ctx); !errors.Is(err, sdk.ErrStreamOverflow) {
			t.Fatalf("stream.Next after overflow = %v, want ErrStreamOverflow", err)
		}
		if !errors.Is(stream.Err(), sdk.ErrStreamOverflow) {
			t.Fatalf("stream.Err() = %v, want ErrStreamOverflow", stream.Err())
		}
	})
}

func TestEventsClosedNotificationTerminatesStream(t *testing.T) {
	var unwatchCount atomic.Int32
	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "events.watch":
			var p schema.APIEventsWatchParams
			_ = json.Unmarshal(req.Params, &p)
			subID := "sub-err"
			if p.Host == "clean" {
				subID = "sub-clean"
			}
			send(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: subID},
			})
			if p.Host == "clean" {
				send(map[string]any{
					"jsonrpc": "2.0", "method": "events.closed",
					"params": schema.APIEventClosedNotification{V: 1, SubscriptionID: subID},
				})
				return
			}
			send(map[string]any{
				"jsonrpc": "2.0", "method": "events.closed",
				"params": schema.APIEventClosedNotification{
					V:              1,
					SubscriptionID: subID,
					Error: &schema.Error{
						Code:    "ssh_failed",
						Kind:    "failed",
						Message: "host stream dropped",
						Try:     "check SSH connection",
						Exit:    1,
					},
				},
			})
		case "events.unwatch":
			unwatchCount.Add(1)
			send(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": schema.APIEventsUnwatchResult{V: 1, Stopped: true},
			})
		}
	})

	ctx := context.Background()
	errStream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
		APIEventsWatchParams: schema.APIEventsWatchParams{Host: "fail"},
	})
	if err != nil {
		t.Fatalf("WatchEvents(fail): %v", err)
	}
	_, nextErr := errStream.Next(ctx)
	re, ok := sdk.AsRPCError(nextErr)
	if !ok || re.ErrorCode() != "ssh_failed" || re.TryHint() != "check SSH connection" {
		t.Fatalf("errStream.Next = %v, want *RPCError ssh_failed", nextErr)
	}
	if !errors.Is(errStream.Err(), nextErr) {
		t.Fatalf("errStream.Err() = %v, want %v", errStream.Err(), nextErr)
	}
	if err := errStream.Close(ctx); err != nil {
		t.Fatalf("errStream.Close: %v", err)
	}

	cleanStream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
		APIEventsWatchParams: schema.APIEventsWatchParams{Host: "clean"},
	})
	if err != nil {
		t.Fatalf("WatchEvents(clean): %v", err)
	}
	if _, err := cleanStream.Next(ctx); !errors.Is(err, io.EOF) || cleanStream.Err() != nil {
		t.Fatalf("cleanStream.Next = %v, Err() = %v, want io.EOF + nil", err, cleanStream.Err())
	}
	if err := cleanStream.Close(ctx); err != nil {
		t.Fatalf("cleanStream.Close: %v", err)
	}
	if got := unwatchCount.Load(); got != 0 {
		t.Fatalf("events.unwatch count = %d, want 0 after events.closed", got)
	}
}

func TestEventStreamOverflowSchedulesRemoteUnwatch(t *testing.T) {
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

	unwatched := make(chan string, 4)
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
				Params json.RawMessage `json:"params"`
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
						SubscriptionID: "sub-overflow",
					},
				})
				// Push two events into a BufferSize: 1 stream without reading.
				for _, state := range []string{"working", "idle"} {
					send(map[string]any{
						"jsonrpc": "2.0",
						"method":  "events.event",
						"params": schema.APIEventNotification{
							V:              1,
							SubscriptionID: "sub-overflow",
							Event: schema.Event{
								V:       1,
								Event:   "state_changed",
								Host:    "my-vps",
								Session: "abcd2345",
								State:   state,
							},
						},
					})
				}
			case "events.unwatch":
				var p schema.APIEventsUnwatchParams
				_ = json.Unmarshal(req.Params, &p)
				unwatched <- p.SubscriptionID
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": schema.APIEventsUnwatchResult{
						V:              1,
						SubscriptionID: p.SubscriptionID,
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

	stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{BufferSize: 1})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}

	// Overflow must automatically schedule remote events.unwatch even before
	// the consumer drains or calls stream.Close.
	select {
	case subID := <-unwatched:
		if subID != "sub-overflow" {
			t.Fatalf("unwatched subID = %q, want sub-overflow", subID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("overflowed stream did not schedule remote events.unwatch")
	}

	// Drain the one buffered event, then verify ErrStreamOverflow.
	if _, err := stream.Next(context.Background()); err != nil {
		t.Fatalf("first Next: %v", err)
	}
	if _, err := stream.Next(context.Background()); !errors.Is(err, sdk.ErrStreamOverflow) {
		t.Fatalf("second Next err = %v, want ErrStreamOverflow", err)
	}
	if err := stream.Close(context.Background()); err != nil {
		t.Fatalf("stream.Close after overflow unwatch: %v", err)
	}

	t.Run("retries_transient_server_busy_then_succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		done := make(chan struct{}, 1)
		cl2 := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-busy-ok"},
				})
				for _, state := range []string{"working", "idle"} {
					send(map[string]any{
						"jsonrpc": "2.0", "method": "events.event",
						"params": schema.APIEventNotification{
							V: 1, SubscriptionID: "sub-busy-ok",
							Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: "s1", State: state},
						},
					})
				}
			case "events.unwatch":
				if attempts.Add(1) < 3 {
					send(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"error": map[string]any{
							"code":    sdk.CodeDomainError,
							"message": "server busy",
							"data":    schema.Error{Code: "server_busy", Kind: "failed", Message: "server busy", Try: "retry"},
						},
					})
					return
				}
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: "sub-busy-ok", Stopped: true},
				})
				select {
				case done <- struct{}{}:
				default:
				}
			case "api.discover":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIDiscoverResult{V: 1, APILevel: 1, APICompatible: 1},
				})
			}
		})

		if _, err := cl2.WatchEvents(context.Background(), sdk.WatchEventsOptions{BufferSize: 1}); err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("abandoned unwatch did not succeed after retries (attempts=%d)", attempts.Load())
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("unwatch attempts = %d, want 3", got)
		}
		if _, err := cl2.Discover(context.Background()); err != nil {
			t.Fatalf("Discover after successful retry failed: %v", err)
		}
	})

	t.Run("persistent_unwatch_failure_closes_transport", func(t *testing.T) {
		var attempts atomic.Int32
		c2SR, c2SW := io.Pipe()
		s2CR, s2CW := io.Pipe()
		var wMu sync.Mutex
		send2 := func(v any) {
			b, err := json.Marshal(v)
			if err != nil {
				return
			}
			wMu.Lock()
			_, _ = s2CW.Write(append(b, '\n'))
			wMu.Unlock()
		}
		srvEOF := make(chan struct{})
		go func() {
			defer close(srvEOF)
			defer s2CW.Close()
			sc := bufio.NewScanner(c2SR)
			for sc.Scan() {
				var req mockRPCReq
				if json.Unmarshal(sc.Bytes(), &req) != nil {
					continue
				}
				switch req.Method {
				case "events.watch":
					send2(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-busy-fail"},
					})
					for _, state := range []string{"working", "idle"} {
						send2(map[string]any{
							"jsonrpc": "2.0", "method": "events.event",
							"params": schema.APIEventNotification{
								V: 1, SubscriptionID: "sub-busy-fail",
								Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: "s1", State: state},
							},
						})
					}
				case "events.unwatch":
					attempts.Add(1)
					send2(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"error": map[string]any{
							"code":    sdk.CodeDomainError,
							"message": "server busy",
							"data":    schema.Error{Code: "server_busy", Kind: "failed", Message: "server busy", Try: "retry"},
						},
					})
				}
			}
		}()

		cl2, err := sdk.NewStreamClient(s2CR, c2SW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		t.Cleanup(func() {
			_ = cl2.Close()
			_ = c2SR.Close()
			<-srvEOF
		})

		if _, err := cl2.WatchEvents(context.Background(), sdk.WatchEventsOptions{BufferSize: 1}); err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		select {
		case <-srvEOF:
		case <-time.After(3 * time.Second):
			t.Fatalf("persistent unwatch failure did not close transport EOF (attempts=%d)", attempts.Load())
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("unwatch attempts = %d, want 3", got)
		}
		_, err = cl2.Discover(context.Background())
		if err == nil || !strings.Contains(err.Error(), "failed to unwatch abandoned subscription") {
			t.Fatalf("Discover after persistent unwatch failure = %v, want cleanup failure error", err)
		}
	})
}
