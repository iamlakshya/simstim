package sdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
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

func TestAbandonedOrderCompactsHandledLateResponses(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	cToSR, cToSW := io.Pipe()
	defer sToCW.Close()
	defer cToSR.Close()

	cl, err := NewStreamClient(sToCR, cToSW, StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	// Abandon call 1 (stays slow/pending in c.abandoned).
	firstFired := make(chan struct{}, 1)
	id1Raw := json.RawMessage("1")
	id1Key, _ := schema.CanonicalJSONRPCID(id1Raw)
	pc1 := &pendingCall{
		ch:           make(chan rpcMessage, 1),
		onLateResult: func(json.RawMessage) { firstFired <- struct{}{} },
	}
	cl.pendingMu.Lock()
	cl.pending[id1Key] = pc1
	cl.pendingMu.Unlock()
	if !cl.abandonPending(id1Key, pc1, true) {
		t.Fatal("abandonPending(1) returned false")
	}

	// Abandon and immediately resolve more than maxAbandonedCalls subsequent calls.
	for i := 2; i <= maxAbandonedCalls+10; i++ {
		raw := json.RawMessage(strconv.Itoa(i))
		key, _ := schema.CanonicalJSONRPCID(raw)
		pc := &pendingCall{
			ch:           make(chan rpcMessage, 1),
			onLateResult: func(json.RawMessage) {},
		}
		cl.pendingMu.Lock()
		cl.pending[key] = pc
		cl.pendingMu.Unlock()
		if !cl.abandonPending(key, pc, true) {
			t.Fatalf("abandonPending(%d) returned false", i)
		}
		cl.dispatchMessage(context.Background(), rpcMessage{JSONRPC: "2.0", ID: raw, Result: json.RawMessage(`{}`)})
	}

	// Call 1 must still be tracked and fire when its late response arrives.
	cl.dispatchMessage(context.Background(), rpcMessage{JSONRPC: "2.0", ID: id1Raw, Result: json.RawMessage(`{}`)})
	select {
	case <-firstFired:
	default:
		t.Fatal("abandoned call 1 was prematurely evicted by already-handled late responses")
	}
}

func TestBlockedProgressCallbackObeysCallDeadlineAndClose(t *testing.T) {
	t.Parallel()
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer sToCW.Close()
		sc := bufio.NewScanner(cToSR)
		for sc.Scan() {
			var req struct {
				ID json.RawMessage `json:"id"`
			}
			if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
				continue
			}
			_, _ = fmt.Fprintf(sToCW, `{"jsonrpc":"2.0","method":"api.progress","params":{"v":1,"request_id":%s,"id":"step","state":"running"}}`+"\n", req.ID)
			_, _ = fmt.Fprintf(sToCW, `{"jsonrpc":"2.0","id":%s,"result":{"v":1,"host":"box","action":"forgot"}}`+"\n", req.ID)
		}
	}()

	cl, err := NewStreamClient(sToCR, cToSW, StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	blockProg := make(chan struct{})
	t.Cleanup(func() {
		close(blockProg)
		_ = cl.Close()
		_ = cToSR.Close()
		<-serverDone
	})

	progStarted := make(chan struct{}, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = cl.RemoveHost(ctx, RemoveHostOptions{
		APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
		OnProgress: func(schema.APIProgressNotification) {
			select {
			case progStarted <- struct{}{}:
			default:
			}
			<-blockProg
		},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RemoveHost with blocked OnProgress err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("RemoveHost waited %v past 120ms deadline", elapsed)
	}
}

type blockingWriteCloser struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriteCloser) Write(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return len(p), nil
}

func (b *blockingWriteCloser) Close() error { return nil }

func TestCallAdmissionBoundedBehindBlockedWriter(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	bw := &blockingWriteCloser{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	cl, err := NewStreamClient(sToCR, bw, StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	// Shrink admission cap in this unit test so saturation is fast and deterministic.
	cl.callSem = make(chan struct{}, 4)
	t.Cleanup(func() {
		close(bw.release)
		_ = cl.Close()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cl.Call(ctx, "api.discover", nil, nil)
		}()
	}

	select {
	case <-bw.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not enter Write")
	}
	// Let queued callers settle behind callSem and confirm pending map never exceeds cap.
	time.Sleep(40 * time.Millisecond)
	cl.pendingMu.Lock()
	pendingCount := len(cl.pending)
	cl.pendingMu.Unlock()
	if pendingCount > 4 {
		t.Fatalf("len(c.pending) = %d behind blocked writer, want <= 4", pendingCount)
	}

	// Extra caller with short timeout must abort cleanly at admission.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel()
	if err := cl.Call(shortCtx, "api.discover", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("saturated Call err = %v, want context.DeadlineExceeded", err)
	}

	cancel()
	wg.Wait()
}
