package stdioapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

func TestProtocolErrorsCancelAndSubscriptionCap(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	startedSlow := make(chan struct{}, 1)
	conn := &fakeConn{
		onList: func(ctx context.Context) ([]client.Session, error) {
			select {
			case startedSlow <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return conn, nil
		},
		WatchHostEvents: func(ctx context.Context, _ client.Host, _ api.EventsWatchArgs, _ func(api.WatchEvent) error) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})
	h := startHarness(t, eng)

	// Parse error (-32700), batch array (-32600), unknown method (-32601), non-object params (-32602).
	h.sendRaw(`{not valid json`)
	_, m := h.readMsg()
	if m.Error == nil || m.Error.Code != -32700 {
		t.Fatalf("parse error = %+v, want -32700", m.Error)
	}

	h.sendRaw(`[{"jsonrpc":"2.0","id":1,"method":"api.discover"}]`)
	_, m = h.readMsg()
	if m.Error == nil || m.Error.Code != -32600 {
		t.Fatalf("batch error = %+v, want -32600", m.Error)
	}

	resp, _ := h.call(2, "no.such.method", nil)
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("unknown method = %+v, want -32601", resp.Error)
	}

	h.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"sessions.show","params":["my-vps/app"]}`)
	_, m = h.readMsg()
	if m.Error == nil || m.Error.Code != -32602 {
		t.Fatalf("array params = %+v, want -32602", m.Error)
	}

	// Oversized line (> MaxLineBytes) returns -32600 and keeps the server healthy.
	h.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"api.discover","pad":"` + strings.Repeat("a", stdioapi.MaxLineBytes+32) + `"}`)
	_, m = h.readMsg()
	if m.Error == nil || m.Error.Code != -32600 {
		t.Fatalf("oversized line = %+v, want -32600", m.Error)
	}
	if okResp, _ := h.call(5, "api.discover", nil); okResp.Error != nil {
		t.Fatalf("server unhealthy after oversized line: %+v", okResp.Error)
	}

	// $/cancelRequest cancels an in-flight slow request.
	h.sendRaw(`{"jsonrpc":"2.0","id":"slow-1","method":"sessions.show","params":{"session":"my-vps/app"}}`)
	select {
	case <-startedSlow:
	case <-time.After(5 * time.Second):
		t.Fatal("slow request did not start")
	}
	h.sendRaw(`{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":"slow-1"}}`)
	_, m = h.readMsg()
	if string(m.ID) != `"slow-1"` || m.Error == nil || m.Error.Code != -32000 {
		t.Fatalf("cancelled response = %+v", m)
	}

	// Subscription cap enforces MaxSubscriptions = 16.
	var subIDs []string
	for i := range stdioapi.MaxSubscriptions {
		r, _ := h.call(100+i, "events.watch", map[string]any{"host": "my-vps", "follow": true})
		if r.Error != nil {
			t.Fatalf("subscription %d failed: %+v", i, r.Error)
		}
		var wr schema.APIEventsWatchResult
		if err := json.Unmarshal(r.Result, &wr); err != nil {
			t.Fatal(err)
		}
		subIDs = append(subIDs, wr.SubscriptionID)
	}
	r, _ := h.call(200, "events.watch", map[string]any{"host": "my-vps", "follow": true})
	if r.Error == nil || r.Error.Code != -32000 {
		t.Fatalf("expected -32000 at subscription cap, got %+v", r.Error)
	}
	var capErr schema.Error
	if err := json.Unmarshal(r.Error.Data, &capErr); err != nil || capErr.Code != "too_many_subscriptions" {
		t.Fatalf("cap error = %+v (err=%v)", capErr, err)
	}
	for i, id := range subIDs {
		if ur, _ := h.call(300+i, "events.unwatch", map[string]any{"subscription_id": id}); ur.Error != nil {
			t.Fatalf("unwatch %s: %+v", id, ur.Error)
		}
	}
}

func TestServerBusyDoesNotDeadlockCancel(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	started := make(chan struct{}, stdioapi.MaxInFlight)
	conn := &fakeConn{
		onList: func(ctx context.Context) ([]client.Session, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
	})
	h := startHarness(t, eng)

	// Fill all MaxInFlight slots.
	for i := range stdioapi.MaxInFlight {
		h.sendRaw(fmt.Sprintf(`{"jsonrpc":"2.0","id":"slot-%d","method":"sessions.show","params":{"session":"my-vps/app"}}`, i))
	}
	for i := range stdioapi.MaxInFlight {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of %d requests started", i, stdioapi.MaxInFlight)
		}
	}

	// The next request must immediately fail with server_busy without blocking the reader loop.
	h.sendRaw(`{"jsonrpc":"2.0","id":"overflow","method":"api.discover"}`)
	_, busyMsg := h.readMsg()
	if string(busyMsg.ID) != `"overflow"` || busyMsg.Error == nil || busyMsg.Error.Code != -32000 {
		t.Fatalf("overflow response = %+v, want -32000 server_busy", busyMsg)
	}
	var se schema.Error
	if err := json.Unmarshal(busyMsg.Error.Data, &se); err != nil || se.Code != "server_busy" || se.Try == "" {
		t.Fatalf("server_busy schema.Error = %+v (err=%v)", se, err)
	}

	// $/cancelRequest must still be processed immediately while all slots are busy.
	h.sendRaw(`{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":"slot-0"}}`)
	_, cancelMsg := h.readMsg()
	if string(cancelMsg.ID) != `"slot-0"` || cancelMsg.Error == nil {
		t.Fatalf("cancelled slot-0 response = %+v", cancelMsg)
	}
}

func TestDuplicateInFlightIDAndMalformedObjectsAndTryHints(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	started := make(chan struct{}, 1)
	conn := &fakeConn{
		onList: func(ctx context.Context) ([]client.Session, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
	})
	h := startHarness(t, eng)

	// 1. Malformed objects without id must return -32600 with id=null and Try hint.
	for _, raw := range []string{`{}`, `{"jsonrpc":"1.0","method":"api.discover"}`} {
		h.sendRaw(raw)
		_, m := h.readMsg()
		if string(m.ID) != "null" || m.Error == nil || m.Error.Code != -32600 || !strings.Contains(m.Error.Message, "Try:") {
			t.Fatalf("malformed %s -> %+v, want id=null -32600 with Try hint", raw, m)
		}
	}

	// 2. Duplicate in-flight id must be rejected with -32600 without breaking cancellation of the first call.
	h.sendRaw(`{"jsonrpc":"2.0","id":"dup-1","method":"sessions.show","params":{"session":"my-vps/app"}}`)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not start")
	}
	h.sendRaw(`{"jsonrpc":"2.0","id":"dup-1","method":"api.discover"}`)
	_, dupMsg := h.readMsg()
	if string(dupMsg.ID) != `"dup-1"` || dupMsg.Error == nil || dupMsg.Error.Code != -32600 || !strings.Contains(dupMsg.Error.Message, "Try:") {
		t.Fatalf("duplicate id response = %+v, want -32600 with Try hint", dupMsg)
	}
	h.sendRaw(`{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":"dup-1"}}`)
	_, origCancel := h.readMsg()
	if string(origCancel.ID) != `"dup-1"` || origCancel.Error == nil || origCancel.Error.Code != -32000 {
		t.Fatalf("original request cancel response = %+v, want -32000 cancelled", origCancel)
	}

	// 3. Protocol and parameter errors all include Try hints.
	resp, _ := h.call(10, "hosts.remove", map[string]any{})
	if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "Try:") {
		t.Fatalf("hosts.remove missing host = %+v, want -32602 with Try hint", resp.Error)
	}
	resp, _ = h.call(11, "no.such.method", nil)
	if resp.Error == nil || resp.Error.Code != -32601 || !strings.Contains(resp.Error.Message, "Try:") {
		t.Fatalf("unknown method = %+v, want -32601 with Try hint", resp.Error)
	}
}

func TestBoundedDrainAndOutboundResponseSizeLimit(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	conn := &fakeConn{
		sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true}},
		peekData: []byte(strings.Repeat("x", 4096)),
		peekCols: 80,
		peekRows: 24,
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
	})

	t.Run("response_too_large_returns_structured_error", func(t *testing.T) {
		t.Parallel()
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.MaxLineBytes = 1024
		done := make(chan error, 1)
		go func() {
			err := srv.Serve(context.Background(), inR, outW)
			_ = outW.Close()
			done <- err
		}()
		sc := bufio.NewScanner(outR)

		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"sessions.peek","params":{"session":"my-vps/app"}}`+"\n")
		if !sc.Scan() {
			t.Fatalf("expected response_too_large frame, err=%v", sc.Err())
		}
		var m wireMsg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if m.Error == nil || m.Error.Code != -32000 {
			t.Fatalf("oversized response = %+v, want -32000 response_too_large", m)
		}
		var se schema.Error
		if err := json.Unmarshal(m.Error.Data, &se); err != nil || se.Code != "response_too_large" || se.Try == "" {
			t.Fatalf("response_too_large schema.Error = %+v (err=%v)", se, err)
		}

		// Server remains healthy afterwards.
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"hosts.list"}`+"\n")
		if !sc.Scan() {
			t.Fatalf("expected hosts.list frame, err=%v", sc.Err())
		}
		var okMsg wireMsg
		if err := json.Unmarshal(sc.Bytes(), &okMsg); err != nil || okMsg.Error != nil {
			t.Fatalf("post-oversize hosts.list = %+v (err=%v)", okMsg, err)
		}
		_ = inW.Close()
		if err := <-done; err != nil {
			t.Fatalf("Serve returned %v", err)
		}
		_ = outR.Close()
	})

	t.Run("unterminated_oversized_input_stops_draining", func(t *testing.T) {
		t.Parallel()
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.MaxLineBytes = 512
		done := make(chan error, 1)
		go func() {
			err := srv.Serve(context.Background(), inR, outW)
			_ = outW.Close()
			done <- err
		}()
		go func() { _, _ = io.Copy(io.Discard, outR) }()

		// Write > 2*MaxLineBytes with no newline and leave stdin open.
		_, _ = io.WriteString(inW, strings.Repeat("z", 1200))
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Serve returned nil on unterminated oversized stream, want drain-exceeded error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Serve drained oversized input without a bound")
		}
		_ = inW.Close()
		_ = outR.Close()
	})
}

func TestServeUnknownLongMethodAndOversizedIDKeepServerAlive(t *testing.T) {
	t.Parallel()
	eng := engine.New(engine.Deps{Store: newTestStore(t)})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	srv.MaxLineBytes = 1024

	srvDone := make(chan error, 1)
	go func() {
		defer outW.Close()
		srvDone <- srv.Serve(context.Background(), inR, outW)
	}()

	var outBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(&outBuf, outR)
	}()

	// 1. Unknown method near MaxLineBytes must truncate the echoed method name
	// instead of exceeding MaxLineBytes and aborting Serve.
	longMethod := strings.Repeat("m", 940)
	_, _ = fmt.Fprintf(inW, `{"jsonrpc":"2.0","id":1,"method":%q}`+"\n", longMethod)
	// 2. Oversized string ID (> MaxLineBytes/4 = 256) must be rejected cleanly
	// with id:null rather than leaving a response unencodable.
	longID := strings.Repeat("i", 300)
	_, _ = fmt.Fprintf(inW, `{"jsonrpc":"2.0","id":%q,"method":"api.discover"}`+"\n", longID)
	// 3. Subsequent valid call must still succeed on the same Serve session.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"hosts.list"}`+"\n")
	_ = inW.Close()

	if err := <-srvDone; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	<-readDone

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d response lines, want 3:\n%s", len(lines), outBuf.String())
	}
	var r1, r2, r3 wireMsg
	for i, dst := range []*wireMsg{&r1, &r2, &r3} {
		if err := json.Unmarshal([]byte(lines[i]), dst); err != nil {
			t.Fatalf("decode line %d: %v (%s)", i, err, lines[i])
		}
	}
	if r1.Error == nil || r1.Error.Code != -32601 || !strings.Contains(r1.Error.Message, "...") {
		t.Fatalf("long unknown method response = %+v, want truncated -32601 error", r1)
	}
	if r2.Error == nil || r2.Error.Code != -32600 || string(r2.ID) != "null" {
		t.Fatalf("oversized id response = %+v, want id:null -32600 error", r2)
	}
	if r3.Error != nil || len(r3.Result) == 0 {
		t.Fatalf("follow-up hosts.list response = %+v, want success", r3)
	}
}

func TestServeUnencodableFallbackErrorFailsTransport(t *testing.T) {
	t.Parallel()
	eng := engine.New(engine.Deps{Store: newTestStore(t)})
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	// Too small for even the fallback error frame (~120 bytes) so deliverError
	// must fail the transport instead of silently dropping the response.
	srv.MaxLineBytes = 80

	var out bytes.Buffer
	err := srv.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"api.discover"}`+"\n"), &out)
	if err == nil {
		t.Fatalf("Serve succeeded with 0-byte silent drop (out=%q), want transport/encode error", out.String())
	}
}

func TestServeCanonicalEscapedStringIDCancelAndDuplicate(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 2)
	canceled := make(chan struct{}, 2)
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	fc := &fakeConn{
		onList: func(ctx context.Context) ([]client.Session, error) {
			started <- struct{}{}
			<-ctx.Done()
			canceled <- struct{}{}
			return nil, ctx.Err()
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	h := startHarness(t, eng)

	// Start in-flight request with id "a<b".
	h.sendRaw(`{"jsonrpc":"2.0","id":"a<b","method":"sessions.list","params":{"host":"my-vps"}}`)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first sessions.list did not start")
	}

	// Duplicate request with JSON-escaped equivalent id "a\u003cb" must be rejected.
	h.sendRaw(`{"jsonrpc":"2.0","id":"a\u003cb","method":"sessions.list","params":{"host":"my-vps"}}`)
	_, dup := h.readMsg()
	if dup.Error == nil || dup.Error.Code != -32600 || !strings.Contains(dup.Error.Message, "duplicate") {
		t.Fatalf("duplicate escaped ID response = %+v, want -32600 duplicate error", dup)
	}

	// $/cancelRequest with JSON-escaped equivalent id "\u0061\u003cb" must cancel it.
	h.sendRaw(`{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":"\u0061\u003cb"}}`)
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("escaped $/cancelRequest did not cancel in-flight request")
	}
	_, done := h.readMsg()
	if done.Error == nil && !strings.Contains(string(done.Result), `"cancelled"`) {
		t.Fatalf("cancelled request returned unexpected result: %+v", done)
	}
}
