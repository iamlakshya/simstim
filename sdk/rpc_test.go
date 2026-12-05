package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

func TestContextCancelSendsCancelRequestAndMultiplexes(t *testing.T) {
	slowStarted := make(chan struct{})
	cancelSeen := make(chan string, 1)

	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "slow.op":
			close(slowStarted)
		case "fast.op":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]bool{"fast": true},
			})
		case "$/cancelRequest":
			var p schema.APICancelRequestParams
			_ = json.Unmarshal(req.Params, &p)
			cancelSeen <- strings.TrimSpace(string(p.ID))
		}
	})

	slowCtx, cancel := context.WithCancel(context.Background())
	slowErrCh := make(chan error, 1)
	go func() {
		slowErrCh <- cl.Call(slowCtx, "slow.op", nil, nil)
	}()

	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow.op never reached mock server")
	}

	// Concurrent fast call succeeds while slow call is in flight.
	var fastRes map[string]bool
	if err := cl.Call(context.Background(), "fast.op", nil, &fastRes); err != nil || !fastRes["fast"] {
		t.Fatalf("fast.op while slow.op in flight = (%+v, %v)", fastRes, err)
	}

	cancel()
	select {
	case err := <-slowErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled slow.op err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow.op did not return after ctx cancel")
	}
	select {
	case gotID := <-cancelSeen:
		if gotID == "" {
			t.Fatal("$/cancelRequest had empty id")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received $/cancelRequest")
	}
}

func TestWatchEventsCancelVsLateResponseAndUnwatchClosesStream(t *testing.T) {
	t.Run("cancelled_watch_late_response_triggers_unwatch", func(t *testing.T) {
		watchReqID := make(chan json.RawMessage, 1)
		releaseLate := make(chan struct{})
		unwatched := make(chan string, 1)

		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				watchReqID <- req.ID
				go func(id json.RawMessage) {
					<-releaseLate
					send(map[string]any{
						"jsonrpc": "2.0", "id": id,
						"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-late"},
					})
				}(req.ID)
			case "events.unwatch":
				var p schema.APIEventsUnwatchParams
				_ = json.Unmarshal(req.Params, &p)
				unwatched <- p.SubscriptionID
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: p.SubscriptionID, Stopped: true},
				})
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{})
			errCh <- err
		}()
		select {
		case <-watchReqID:
		case <-time.After(2 * time.Second):
			t.Fatal("events.watch never arrived at server")
		}
		cancel()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("WatchEvents cancel err = %v, want context.Canceled", err)
		}
		close(releaseLate)
		select {
		case subID := <-unwatched:
			if subID != "sub-late" {
				t.Fatalf("late unwatched sub = %q, want sub-late", subID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("SDK did not unwatch late events.watch subscription")
		}
	})

	t.Run("direct_unwatch_closes_local_event_stream", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-direct"},
				})
			case "events.unwatch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: "sub-direct", Stopped: true},
				})
			}
		})

		ctx := context.Background()
		stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cl.UnwatchEvents(ctx, sdk.UnwatchEventsOptions{SubscriptionID: stream.SubscriptionID()}); err != nil {
			t.Fatalf("UnwatchEvents: %v", err)
		}
		if _, err := stream.Next(ctx); !errors.Is(err, io.EOF) {
			t.Fatalf("stream.Next after direct UnwatchEvents = %v, want io.EOF", err)
		}
	})
}
