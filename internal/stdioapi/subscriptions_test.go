package stdioapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

func TestEventsWatchFollowEOFNoDeadlock(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "hangbox", SSH: "hangbox"})
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})

	// Send events.watch (follow: true) immediately followed by EOF across many
	// iterations so both orderings (EOF before startSubscription, and
	// startSubscription before EOF) are exercised under -race without hanging.
	reqLine := `{"jsonrpc":"2.0","id":1,"method":"events.watch","params":{"host":"hangbox","follow":true}}` + "\n"
	for i := range 50 {
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(context.Background(), strings.NewReader(reqLine), io.Discard)
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iter %d: Serve returned %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("iter %d: Serve deadlocked after events.watch follow + immediate EOF", i)
		}
	}
}

func TestEventsWatchFollowNotificationAndBrokenStdoutNoLeak(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	watchCalls := make(chan struct{}, 4)
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			select {
			case watchCalls <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		},
	})

	// 1. A notification (no id) for events.watch follow=true must not open or leak a subscription slot.
	h := startHarness(t, eng)
	h.sendRaw(`{"jsonrpc":"2.0","method":"events.watch","params":{"host":"my-vps","follow":true}}`)
	// Verify all MaxSubscriptions slots remain available afterwards.
	var subIDs []string
	for i := range stdioapi.MaxSubscriptions {
		r, _ := h.call(10+i, "events.watch", map[string]any{"host": "my-vps", "follow": true})
		if r.Error != nil {
			t.Fatalf("subscription %d failed after follow notification: %+v", i, r.Error)
		}
		var wr schema.APIEventsWatchResult
		if err := json.Unmarshal(r.Result, &wr); err != nil {
			t.Fatal(err)
		}
		subIDs = append(subIDs, wr.SubscriptionID)
	}
	for i, id := range subIDs {
		if ur, _ := h.call(100+i, "events.unwatch", map[string]any{"subscription_id": id}); ur.Error != nil {
			t.Fatalf("unwatch %s: %+v", id, ur.Error)
		}
	}

	// 2. When writing the events.watch result fails on a broken stdout write,
	// the subscription is cancelled immediately and Serve stops cleanly with
	// the write error even while stdin remains open.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	writeFailed := make(chan struct{})
	fw := &failOnceWriter{w: outW, err: errors.New("broken pipe"), onFail: writeFailed}
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, fw)
		_ = outW.Close()
		done <- err
	}()
	// First watch response write fails; Serve must abort cleanly without waiting
	// for stdin to close.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"events.watch","params":{"host":"my-vps","follow":true}}`+"\n")
	select {
	case <-writeFailed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for failed watch write")
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("broken stdout Serve returned %v, want broken pipe error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve hung after writeResult failed on broken stdout")
	}
	_ = inW.Close()
	_ = outR.Close()
}

func TestEventsWatchClosedNotificationOnFailureAndCleanEnd(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	var mu sync.Mutex
	mode := "fail"
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(_ context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			mu.Lock()
			m := mode
			mu.Unlock()
			if m == "fail" {
				return &client.UserError{
					Code: "ssh_failed",
					Kind: client.KindFailed,
					Msg:  "connection dropped",
					Hint: "check SSH connectivity",
				}
			}
			return nil
		},
	})
	h := startHarness(t, eng)

	// 1. Failing watch emits events.closed with structured Error.
	resp, _ := h.call(1, "events.watch", map[string]any{"host": "my-vps", "follow": true})
	if resp.Error != nil {
		t.Fatalf("events.watch error: %+v", resp.Error)
	}
	var wr schema.APIEventsWatchResult
	if err := json.Unmarshal(resp.Result, &wr); err != nil {
		t.Fatal(err)
	}
	_, closedMsg := h.readMsg()
	if closedMsg.Method != "events.closed" {
		t.Fatalf("expected events.closed, got %+v", closedMsg)
	}
	if err := schema.Validate("api_events_closed", closedMsg.Params); err != nil {
		t.Fatalf("events.closed schema invalid: %v\n%s", err, closedMsg.Params)
	}
	var closed schema.APIEventClosedNotification
	if err := json.Unmarshal(closedMsg.Params, &closed); err != nil {
		t.Fatal(err)
	}
	if closed.SubscriptionID != wr.SubscriptionID || closed.Error == nil || closed.Error.Code != "ssh_failed" {
		t.Fatalf("closed notification = %+v, want sub=%s code=ssh_failed", closed, wr.SubscriptionID)
	}

	// 2. Clean upstream completion emits events.closed with Error == nil.
	mu.Lock()
	mode = "eof"
	mu.Unlock()
	resp, _ = h.call(2, "events.watch", map[string]any{"host": "my-vps", "follow": true})
	if resp.Error != nil {
		t.Fatalf("events.watch (clean end) error: %+v", resp.Error)
	}
	if err := json.Unmarshal(resp.Result, &wr); err != nil {
		t.Fatal(err)
	}
	_, closedMsg = h.readMsg()
	if closedMsg.Method != "events.closed" {
		t.Fatalf("expected events.closed on clean end, got %+v", closedMsg)
	}
	var cleanClosed schema.APIEventClosedNotification
	if err := json.Unmarshal(closedMsg.Params, &cleanClosed); err != nil {
		t.Fatal(err)
	}
	if cleanClosed.SubscriptionID != wr.SubscriptionID || cleanClosed.Error != nil {
		t.Fatalf("clean closed notification = %+v, want sub=%s error=nil", cleanClosed, wr.SubscriptionID)
	}
}

func TestStdinEOFSubscriptionShutdown(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	t.Run("eof_aborts_blocked_stdout_in_live_subscription", func(t *testing.T) {
		t.Parallel()
		emitNow := make(chan struct{})
		subExited := make(chan struct{})
		eng := engine.New(engine.Deps{
			Store: store,
			WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
				defer close(subExited)
				select {
				case <-emitNow:
				case <-ctx.Done():
					return ctx.Err()
				}
				return emit(api.WatchEvent{
					Event:   api.EventTurnDone,
					Host:    "my-vps",
					Session: "abcd2345",
					Time:    time.Now().UTC(),
				})
			},
		})

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer outR.Close()

		writeStarted := make(chan struct{})
		sw := &signalPipeWriter{
			PipeWriter: outW,
			signalAt:   2, // 1st write = events.watch result, 2nd write = events.event notification
			signalled:  writeStarted,
		}

		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 100 * time.Millisecond
		serveDone := make(chan error, 1)
		go func() {
			serveDone <- srv.Serve(context.Background(), inR, sw)
		}()

		// Start a live subscription and consume its response so reqWG drains to 0.
		if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"events.watch","params":{"host":"my-vps","follow":true}}`+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(outR).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read events.watch response: %v", err)
		}
		var resp wireMsg
		if err := json.Unmarshal(line, &resp); err != nil || resp.Error != nil {
			t.Fatalf("events.watch response = %s (err=%v)", line, err)
		}

		// Stop reading outR and trigger an events.event notification that blocks
		// inside outW.Write.
		close(emitNow)
		select {
		case <-writeStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("subscription did not attempt to write events.event")
		}

		// Close stdin (EOF) with no ordinary requests in flight; Serve must abort
		// blocked stdout after EOFDrainTimeout and join the subscription goroutine.
		if err := inW.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Fatal("Serve did not finish after stdin EOF with blocked subscription stdout")
		}
		select {
		case <-subExited:
		default:
			t.Fatal("Serve returned while live subscription goroutine was still blocked on stdout")
		}
	})

	t.Run("eof_waits_for_healthy_subscription_teardown_beyond_200ms", func(t *testing.T) {
		t.Parallel()
		watchEntered := make(chan struct{})
		var subCleanedUp atomic.Bool
		eng := engine.New(engine.Deps{
			Store: store,
			WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
				close(watchEntered)
				<-ctx.Done()
				time.Sleep(300 * time.Millisecond)
				subCleanedUp.Store(true)
				return ctx.Err()
			},
		})

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer outR.Close()

		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 2 * time.Second
		serveDone := make(chan error, 1)
		go func() {
			err := srv.Serve(context.Background(), inR, outW)
			_ = outW.Close()
			serveDone <- err
		}()

		if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"events.watch","params":{"host":"my-vps","follow":true}}`+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(outR).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read events.watch response: %v", err)
		}
		var resp wireMsg
		if err := json.Unmarshal(line, &resp); err != nil || resp.Error != nil {
			t.Fatalf("events.watch response = %s (err=%v)", line, err)
		}
		select {
		case <-watchEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("subscription goroutine did not enter WatchHostEvents")
		}

		if err := inW.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-serveDone:
			if err != nil {
				t.Fatalf("Serve returned %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not finish after healthy subscription teardown")
		}
		if !subCleanedUp.Load() {
			t.Fatal("Serve returned before subscription goroutine finished unwinding")
		}
	})
}

func TestSubscriptionsUnwindingCountsTowardMaxSubscriptions(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	entered := make(chan struct{}, stdioapi.MaxSubscriptions+4)
	releaseUnwind := make(chan struct{})
	var live, peak atomic.Int32
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			cur := live.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			entered <- struct{}{}
			defer live.Add(-1)
			<-ctx.Done()
			<-releaseUnwind
			return ctx.Err()
		},
	})
	h := startHarness(t, eng)
	defer close(releaseUnwind)

	// Fill all MaxSubscriptions slots, wait for each watcher to enter
	// WatchHostEvents, and unwatch while watchers remain unwinding behind
	// releaseUnwind. Capacity must stay reserved until they exit.
	for i := range stdioapi.MaxSubscriptions {
		r, _ := h.call(100+i, "events.watch", map[string]any{"host": "my-vps", "follow": true})
		if r.Error != nil {
			t.Fatalf("watch %d failed: %+v", i, r.Error)
		}
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("watcher %d did not enter WatchHostEvents", i)
		}
		var wr schema.APIEventsWatchResult
		if err := json.Unmarshal(r.Result, &wr); err != nil {
			t.Fatal(err)
		}
		ur, _ := h.call(200+i, "events.unwatch", map[string]any{"subscription_id": wr.SubscriptionID})
		if ur.Error != nil {
			t.Fatalf("unwatch %d failed: %+v", i, ur.Error)
		}
		var ures schema.APIEventsUnwatchResult
		if err := json.Unmarshal(ur.Result, &ures); err != nil || !ures.Stopped {
			t.Fatalf("first unwatch %d = %+v (%v), want stopped=true", i, ures, err)
		}
		// Second unwatch on an unwinding subscription must return stopped=false.
		ur2, _ := h.call(300+i, "events.unwatch", map[string]any{"subscription_id": wr.SubscriptionID})
		var ures2 schema.APIEventsUnwatchResult
		if err := json.Unmarshal(ur2.Result, &ures2); err != nil || ures2.Stopped {
			t.Fatalf("second unwatch %d = %+v (%v), want stopped=false", i, ures2, err)
		}
	}

	// Opening one more subscription while all MaxSubscriptions watchers are still
	// unwinding must fail with too_many_subscriptions.
	over, _ := h.call(999, "events.watch", map[string]any{"host": "my-vps", "follow": true})
	if over.Error == nil || over.Error.Code != -32000 {
		t.Fatalf("watch beyond unwinding cap = %+v, want -32000 too_many_subscriptions", over)
	}
	var se schema.Error
	if err := json.Unmarshal(over.Error.Data, &se); err != nil || se.Code != "too_many_subscriptions" {
		t.Fatalf("cap error = %+v (%v), want too_many_subscriptions", se, err)
	}
	if p := peak.Load(); p > stdioapi.MaxSubscriptions {
		t.Fatalf("peak live watchers = %d, want <= %d", p, stdioapi.MaxSubscriptions)
	}
}

func TestSubscriptionsUnwatchNeverEmitsSpuriousEventsClosed(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			<-ctx.Done()
			return nil
		},
	})
	h := startHarness(t, eng)

	for i := range stdioapi.MaxSubscriptions - 2 {
		r, notifs := h.call(1000+i*2, "events.watch", map[string]any{"host": "my-vps", "follow": true})
		if r.Error != nil {
			t.Fatalf("iter %d watch: %+v", i, r.Error)
		}
		var wr schema.APIEventsWatchResult
		if err := json.Unmarshal(r.Result, &wr); err != nil {
			t.Fatal(err)
		}
		ur, unwatchNotifs := h.call(1000+i*2+1, "events.unwatch", map[string]any{"subscription_id": wr.SubscriptionID})
		if ur.Error != nil {
			t.Fatalf("iter %d unwatch: %+v", i, ur.Error)
		}
		for _, n := range append(notifs, unwatchNotifs...) {
			if n.Method == "events.closed" {
				t.Fatalf("iter %d emitted spurious events.closed after events.unwatch: %+v", i, n)
			}
		}
	}
	// Drain with a synchronous discover call so any delayed notification would surface.
	r, tailNotifs := h.call(9999, "api.discover", nil)
	if r.Error != nil {
		t.Fatalf("discover: %+v", r.Error)
	}
	for _, n := range tailNotifs {
		if n.Method == "events.closed" {
			t.Fatalf("spurious delayed events.closed notification: %+v", n)
		}
	}
}

func TestSubscriptionsEOFShutdownNeverEmitsSpuriousEventsClosed(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			<-ctx.Done()
			return nil
		},
	})
	reqLine := `{"jsonrpc":"2.0","id":1,"method":"events.watch","params":{"host":"my-vps","follow":true}}` + "\n"
	for i := range 25 {
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		var out strings.Builder
		if err := srv.Serve(context.Background(), strings.NewReader(reqLine), &out); err != nil {
			t.Fatalf("iter %d Serve: %v", i, err)
		}
		if strings.Contains(out.String(), `"events.closed"`) {
			t.Fatalf("iter %d emitted spurious events.closed on EOF shutdown:\n%s", i, out.String())
		}
	}
}
