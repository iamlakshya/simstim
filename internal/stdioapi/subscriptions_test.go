package stdioapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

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
