package sdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	t.Run("bounded_workers_and_skip_queued_on_cancel", func(t *testing.T) {
		c2SR, c2SW := io.Pipe()
		s2CR, s2CW := io.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			defer s2CW.Close()
			sc := bufio.NewScanner(c2SR)
			for sc.Scan() {
				var req struct {
					ID json.RawMessage `json:"id"`
				}
				if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
					continue
				}
				_, _ = fmt.Fprintf(s2CW, `{"jsonrpc":"2.0","method":"api.progress","params":{"v":1,"request_id":%s,"id":"step.1","state":"running"}}`+"\n", req.ID)
				_, _ = fmt.Fprintf(s2CW, `{"jsonrpc":"2.0","method":"api.progress","params":{"v":1,"request_id":%s,"id":"step.2","state":"running"}}`+"\n", req.ID)
				_, _ = fmt.Fprintf(s2CW, `{"jsonrpc":"2.0","id":%s,"result":{"v":1,"host":"box","action":"forgot"}}`+"\n", req.ID)
			}
		}()

		cl2, err := NewStreamClient(s2CR, c2SW, StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		release := make(chan struct{})
		var releaseOnce sync.Once
		unlockAll := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(func() {
			unlockAll()
			_ = cl2.Close()
			_ = c2SR.Close()
			<-srvDone
		})

		var step2Count atomic.Int32
		totalCalls := maxProgressWorkers + 4
		var callWG sync.WaitGroup
		for range totalCalls {
			callWG.Add(1)
			go func() {
				defer callWG.Done()
				cctx, ccancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
				defer ccancel()
				_, _ = cl2.RemoveHost(cctx, RemoveHostOptions{
					APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
					OnProgress: func(p schema.APIProgressNotification) {
						if p.ID == "step.2" {
							step2Count.Add(1)
							return
						}
						<-release
					},
				})
			}()
		}
		callWG.Wait()

		cl2.progMu.Lock()
		workers := cl2.progWorkers
		cl2.progMu.Unlock()
		if workers > maxProgressWorkers {
			t.Fatalf("progWorkers = %d, want <= %d", workers, maxProgressWorkers)
		}

		unlockAll()
		if err := cl2.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := step2Count.Load(); got != 0 {
			t.Fatalf("cancelled calls still invoked %d queued step.2 callbacks, want 0", got)
		}
	})

	t.Run("reentrant_rpc_in_progress_at_call_sem_capacity", func(t *testing.T) {
		c3SR, c3SW := io.Pipe()
		s3CR, s3CW := io.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			defer s3CW.Close()
			sc := bufio.NewScanner(c3SR)
			for sc.Scan() {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
					continue
				}
				switch req.Method {
				case "hosts.remove":
					_, _ = fmt.Fprintf(s3CW, `{"jsonrpc":"2.0","method":"api.progress","params":{"v":1,"request_id":%s,"id":"step.1","state":"running"}}`+"\n", req.ID)
					_, _ = fmt.Fprintf(s3CW, `{"jsonrpc":"2.0","id":%s,"result":{"v":1,"host":"box","action":"forgot"}}`+"\n", req.ID)
				case "api.discover":
					_, _ = fmt.Fprintf(s3CW, `{"jsonrpc":"2.0","id":%s,"result":{"v":1,"api_level":1,"api_compatible":1}}`+"\n", req.ID)
				}
			}
		}()

		cl3, err := NewStreamClient(s3CR, c3SW, StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		cl3.callSem = make(chan struct{}, 1)
		t.Cleanup(func() {
			_ = cl3.Close()
			_ = c3SR.Close()
			<-srvDone
		})

		nestedErr := make(chan error, 1)
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer ccancel()
		_, err = cl3.RemoveHost(cctx, RemoveHostOptions{
			APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
			OnProgress: func(schema.APIProgressNotification) {
				_, derr := cl3.Discover(cctx)
				nestedErr <- derr
			},
		})
		if err != nil {
			t.Fatalf("RemoveHost at callSem capacity 1 failed: %v", err)
		}
		if derr := <-nestedErr; derr != nil {
			t.Fatalf("nested Discover inside OnProgress at callSem capacity 1 failed: %v", derr)
		}
	})

	t.Run("eight_concurrent_reentrant_progress_rpcs", func(t *testing.T) {
		c4SR, c4SW := io.Pipe()
		s4CR, s4CW := io.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			defer s4CW.Close()
			sc := bufio.NewScanner(c4SR)
			for sc.Scan() {
				var req struct {
					ID json.RawMessage `json:"id"`
				}
				if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
					continue
				}
				_, _ = fmt.Fprintf(s4CW, `{"jsonrpc":"2.0","method":"api.progress","params":{"v":1,"request_id":%s,"id":"step.1","state":"running"}}`+"\n", req.ID)
				_, _ = fmt.Fprintf(s4CW, `{"jsonrpc":"2.0","id":%s,"result":{"v":1,"host":"box","action":"forgot"}}`+"\n", req.ID)
			}
		}()

		var globalCount atomic.Int32
		cl4, err := NewStreamClient(s4CR, c4SW, StreamOptions{
			OnProgress: func(schema.APIProgressNotification) {
				globalCount.Add(1)
			},
		})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		t.Cleanup(func() {
			_ = cl4.Close()
			_ = c4SR.Close()
			<-srvDone
		})

		// Occupy all maxProgressWorkers simultaneously before any callback
		// starts its nested RPC, proving reentrant RPCs with OnProgress and
		// context.Background() (plus a depth-2 nested RPC) never deadlock.
		var entered atomic.Int32
		allOccupied := make(chan struct{})
		var nestedProgCount atomic.Int32
		var depth2ProgCount atomic.Int32
		errCh := make(chan error, 3*maxProgressWorkers)
		var wg sync.WaitGroup
		for range maxProgressWorkers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, rerr := cl4.RemoveHost(context.Background(), RemoveHostOptions{
					APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
					OnProgress: func(schema.APIProgressNotification) {
						if entered.Add(1) == maxProgressWorkers {
							close(allOccupied)
						}
						<-allOccupied
						_, nerr := cl4.RemoveHost(context.Background(), RemoveHostOptions{
							APIHostRemoveParams: schema.APIHostRemoveParams{Host: "nested"},
							OnProgress: func(schema.APIProgressNotification) {
								nestedProgCount.Add(1)
								_, d2err := cl4.RemoveHost(context.Background(), RemoveHostOptions{
									APIHostRemoveParams: schema.APIHostRemoveParams{Host: "depth2"},
									OnProgress: func(schema.APIProgressNotification) {
										depth2ProgCount.Add(1)
									},
								})
								if d2err != nil {
									errCh <- d2err
								}
							},
						})
						if nerr != nil {
							errCh <- nerr
						}
					},
				})
				if rerr != nil {
					errCh <- rerr
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for rerr := range errCh {
			t.Fatalf("reentrant RPC failed: %v", rerr)
		}
		if got := nestedProgCount.Load(); got != maxProgressWorkers {
			t.Fatalf("nested OnProgress calls = %d, want %d", got, maxProgressWorkers)
		}
		if got := depth2ProgCount.Load(); got != maxProgressWorkers {
			t.Fatalf("depth-2 OnProgress calls = %d, want %d", got, maxProgressWorkers)
		}
		if got := globalCount.Load(); got != 3*maxProgressWorkers {
			t.Fatalf("global OnProgress calls = %d, want %d", got, 3*maxProgressWorkers)
		}

		// Also cover indirect reentrancy (callback waiting on a child goroutine
		// that issues an RPC with context.Background()) across all 8 workers.
		var entered2 atomic.Int32
		allOccupied2 := make(chan struct{})
		var indirectProgCount atomic.Int32
		errCh2 := make(chan error, 2*maxProgressWorkers)
		var wg2 sync.WaitGroup
		for range maxProgressWorkers {
			wg2.Add(1)
			go func() {
				defer wg2.Done()
				_, rerr := cl4.RemoveHost(context.Background(), RemoveHostOptions{
					APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
					OnProgress: func(schema.APIProgressNotification) {
						if entered2.Add(1) == maxProgressWorkers {
							close(allOccupied2)
						}
						<-allOccupied2
						done := make(chan error, 1)
						go func() {
							_, nerr := cl4.RemoveHost(context.Background(), RemoveHostOptions{
								APIHostRemoveParams: schema.APIHostRemoveParams{Host: "indirect"},
								OnProgress: func(schema.APIProgressNotification) {
									indirectProgCount.Add(1)
								},
							})
							done <- nerr
						}()
						if nerr := <-done; nerr != nil {
							errCh2 <- nerr
						}
					},
				})
				if rerr != nil {
					errCh2 <- rerr
				}
			}()
		}
		wg2.Wait()
		close(errCh2)
		for rerr := range errCh2 {
			t.Fatalf("indirect reentrant RPC failed: %v", rerr)
		}
		if got := indirectProgCount.Load(); got != maxProgressWorkers {
			t.Fatalf("indirect nested OnProgress calls = %d, want %d", got, maxProgressWorkers)
		}
	})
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

func TestJSONLineSizeRejectsOverflowBeforeAllocation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		payloadLen   int
		maxLineBytes int
		wantOK       bool
		wantSize     int
	}{
		{name: "negative_payload", payloadLen: -1, maxLineBytes: 128},
		{name: "zero_limit", payloadLen: 0, maxLineBytes: 0},
		{name: "maxint_limit", payloadLen: 10, maxLineBytes: math.MaxInt},
		{name: "maxint_payload", payloadLen: math.MaxInt, maxLineBytes: DefaultMaxLineBytes},
		{name: "maxint_both", payloadLen: math.MaxInt, maxLineBytes: math.MaxInt},
		{name: "exact_limit_leaves_no_room_for_newline", payloadLen: 128, maxLineBytes: 128},
		{name: "max_valid_payload", payloadLen: 127, maxLineBytes: 128, wantOK: true, wantSize: 128},
		{name: "largest_safe_boundary", payloadLen: math.MaxInt - 2, maxLineBytes: math.MaxInt - 1, wantOK: true, wantSize: math.MaxInt - 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jsonLineSize(tc.payloadLen, tc.maxLineBytes)
			if tc.wantOK {
				if err != nil || got != tc.wantSize {
					t.Fatalf("jsonLineSize(%d, %d) = (%d, %v), want (%d, nil)", tc.payloadLen, tc.maxLineBytes, got, err, tc.wantSize)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Try:") {
				t.Fatalf("jsonLineSize(%d, %d) = (%d, %v), want error with Try: hint", tc.payloadLen, tc.maxLineBytes, got, err)
			}
		})
	}

	line, err := frameJSONLine([]byte(`{"jsonrpc":"2.0"}`), 18)
	if err != nil || string(line) != "{\"jsonrpc\":\"2.0\"}\n" {
		t.Fatalf("frameJSONLine exact fit = (%q, %v)", line, err)
	}
	if _, err := frameJSONLine([]byte(`{"jsonrpc":"2.0"}`), 17); err == nil {
		t.Fatal("frameJSONLine accepted payload with no room for trailing newline")
	}
	got, err := readBoundedLine(bufio.NewReader(strings.NewReader("{\"ok\":true}\n")), math.MaxInt)
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("readBoundedLine(math.MaxInt) = (%q, %v)", got, err)
	}
}
