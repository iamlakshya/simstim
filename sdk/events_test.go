package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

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
}
