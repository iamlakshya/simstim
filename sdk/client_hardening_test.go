package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

func TestBlockedWriteHonorsCancelAndClose(t *testing.T) {
	// Unread cToSR causes writes to cToSW to block indefinitely.
	cToSR, cToSW := io.Pipe()
	defer cToSR.Close()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err = cl.Discover(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Discover on blocked pipe = %v, want context.DeadlineExceeded", err)
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- cl.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close on blocked write returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Close deadlocked while a write was blocked")
	}
}

func TestOnProgressReentrantRPCAndClose(t *testing.T) {
	t.Run("reentrant_rpc_inside_on_progress", func(t *testing.T) {
		var cl *sdk.Client
		cl = startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "hosts.remove":
				send(map[string]any{
					"jsonrpc": "2.0", "method": "api.progress",
					"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "step.1", State: "running"},
				})
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.HostRmResult{V: 1, Host: "box", Action: "forgot"},
				})
			case "hosts.list":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIHostListResult{V: 1, Hosts: []schema.Host{{V: 1, Name: "box"}}},
				})
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var nestedHosts int
		var nestedErr error
		_, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
			APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
			OnProgress: func(schema.APIProgressNotification) {
				res, err := cl.ListHosts(ctx)
				nestedErr = err
				nestedHosts = len(res.Hosts)
			},
		})
		if err != nil {
			t.Fatalf("RemoveHost: %v", err)
		}
		if nestedErr != nil || nestedHosts != 1 {
			t.Fatalf("reentrant ListHosts = (%d, %v), want (1, nil)", nestedHosts, nestedErr)
		}
	})

	t.Run("reentrant_close_inside_on_progress", func(t *testing.T) {
		var cl *sdk.Client
		cl = startMockServer(t, func(req mockRPCReq, send func(any)) {
			if req.Method != "hosts.remove" {
				return
			}
			send(map[string]any{
				"jsonrpc": "2.0", "method": "api.progress",
				"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "step.1", State: "running"},
			})
		})

		done := make(chan error, 1)
		go func() {
			_, err := cl.RemoveHost(context.Background(), sdk.RemoveHostOptions{
				APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
				OnProgress: func(schema.APIProgressNotification) {
					_ = cl.Close()
				},
			})
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, sdk.ErrClosed) {
				t.Fatalf("RemoveHost after reentrant Close = %v, want ErrClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reentrant Close inside OnProgress deadlocked")
		}
	})
}

type readerOnly struct {
	r io.Reader
}

func (ro readerOnly) Read(p []byte) (int, error) { return ro.r.Read(p) }

func TestCloseNonCloserReaderAndGrandchildStderr(t *testing.T) {
	t.Run("non_closer_reader_bounds_close", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		defer cToSR.Close()
		sToCR, sToCW := io.Pipe()
		defer sToCR.Close()
		defer sToCW.Close()

		cl, err := sdk.NewStreamClient(readerOnly{r: sToCR}, cToSW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- cl.Close() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Close returned %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Client.Close hung on non-io.Closer reader")
		}
	})

	t.Run("close_input_hook_interrupts_reader", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		defer cToSR.Close()
		sToCR, sToCW := io.Pipe()
		defer sToCW.Close()

		var hookCalled atomic.Bool
		cl, err := sdk.NewStreamClient(readerOnly{r: sToCR}, cToSW, sdk.StreamOptions{
			CloseInput: func() error {
				hookCalled.Store(true)
				return sToCR.Close()
			},
		})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("Close returned %v", err)
		}
		if !hookCalled.Load() {
			t.Fatal("StreamOptions.CloseInput was not called")
		}
	})

	t.Run("grandchild_holding_stderr_bounded_by_wait_delay", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX /bin/sh subprocess regression test")
		}
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", "sleep 30 >&2 & exit 0", "--"},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		start := time.Now()
		_ = cl.Close()
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Close took %v despite WaitDelay, likely waited on grandchild stderr", elapsed)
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

func TestEventStreamCloseCancelledContextAndRetry(t *testing.T) {
	t.Run("cancelled_and_nil_ctx_still_unwatch", func(t *testing.T) {
		var unwatchIDs []string
		var mu sync.Mutex
		var seq atomic.Int32
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				id := "sub-" + string(rune('a'+seq.Add(1)-1))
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

func TestOversizedLineWithoutNewlineFailsImmediately(t *testing.T) {
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	go func() {
		sc := bufio.NewScanner(cToSR)
		if sc.Scan() {
			// Write > MaxLineBytes with NO trailing newline and keep pipe open.
			_, _ = io.WriteString(sToCW, strings.Repeat("x", 300))
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{MaxLineBytes: 128})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	defer func() { _ = cl.Close() }()

	done := make(chan error, 1)
	go func() {
		_, err := cl.Discover(context.Background())
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "exceeded 128 bytes") {
			t.Fatalf("Discover err = %v, want immediate bounded-size error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SDK drained oversized unterminated line instead of failing immediately")
	}
}
