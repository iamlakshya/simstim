package sdk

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
)

func TestWatchEventsCancelDuringDispatchUnwatchesAndLeavesNoLeakedSub(t *testing.T) {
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

	watchArrived := make(chan json.RawMessage, 1)
	unwatched := make(chan string, 1)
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
				watchArrived <- req.ID
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": schema.APIEventsWatchResult{
						V:              1,
						Following:      true,
						SubscriptionID: "sub-dispatch-race",
					},
				})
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

	cl, err := NewStreamClient(sToCR, cToSW, StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		_ = cToSR.Close()
		<-serverDone
	})

	// Hold subMu so dispatchMessage pops pc from c.pending and then blocks in
	// registerSubscription before setSubscriptionID and c.subs insertion run.
	cl.subMu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			cl.subMu.Unlock()
		}
	}
	defer unlock()

	ctx, cancel := context.WithCancel(context.Background())
	type watchOut struct {
		stream *EventStream
		err    error
	}
	watchDone := make(chan watchOut, 1)
	go func() {
		st, werr := cl.WatchEvents(ctx, WatchEventsOptions{})
		watchDone <- watchOut{stream: st, err: werr}
	}()

	select {
	case <-watchArrived:
	case <-time.After(2 * time.Second):
		t.Fatal("events.watch request never reached server")
	}

	// Wait until readLoop has popped pc from c.pending and is blocked inside
	// pc.onResult -> registerSubscription waiting on subMu.
	deadline := time.Now().Add(2 * time.Second)
	for {
		cl.pendingMu.Lock()
		n := len(cl.pending)
		cl.pendingMu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("readLoop did not pop pending events.watch response in time")
		}
		time.Sleep(time.Millisecond)
	}

	// Cancel ctx right in the window between c.pending pop and registerSubscription.
	cancel()

	// WatchEvents must wait for dispatchMessage to finish onResult rather than
	// returning early while registerSubscription is still pending.
	select {
	case out := <-watchDone:
		t.Fatalf("WatchEvents returned prematurely (%v, %v) before registerSubscription completed", out.stream, out.err)
	case <-time.After(40 * time.Millisecond):
	}

	unlock()

	select {
	case out := <-watchDone:
		if out.stream != nil || !errors.Is(out.err, context.Canceled) {
			t.Fatalf("WatchEvents = (%v, %v), want (nil, context.Canceled)", out.stream, out.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WatchEvents did not finish after releasing subMu")
	}

	select {
	case subID := <-unwatched:
		if subID != "sub-dispatch-race" {
			t.Fatalf("unwatched subscription = %q, want sub-dispatch-race", subID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received events.unwatch for cancelled watch response")
	}

	cl.subMu.Lock()
	leaked := len(cl.subs)
	cl.subMu.Unlock()
	if leaked != 0 {
		t.Fatalf("client kept %d leaked subscription(s) in c.subs after cancelled WatchEvents, want 0", leaked)
	}
}
