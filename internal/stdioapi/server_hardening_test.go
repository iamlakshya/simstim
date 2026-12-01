package stdioapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func TestServeCancelWithOpenStdinAndBlockedStdout(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	t.Run("cancel_returns_promptly_while_stdin_open", func(t *testing.T) {
		t.Parallel()
		eng := engine.New(engine.Deps{Store: store})
		inR, inW := io.Pipe()
		defer inW.Close()
		outR, outW := io.Pipe()
		defer outR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		done := make(chan error, 1)
		go func() {
			err := srv.Serve(ctx, inR, outW)
			_ = outW.Close()
			done <- err
		}()

		time.Sleep(30 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v after cancel, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Serve hung on open stdin pipe after context cancellation")
		}
	})

	t.Run("eof_drain_timeout_aborts_blocked_stdout_write", func(t *testing.T) {
		t.Parallel()
		conn := &fakeConn{
			sessions: []client.Session{{ID: "abcd2345", Name: "work", Alive: true}},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
		})
		// Unread io.Pipe blocks outW.Write indefinitely until aborted.
		outR, outW := io.Pipe()
		defer outR.Close()

		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 100 * time.Millisecond
		reqLine := `{"jsonrpc":"2.0","id":1,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(context.Background(), strings.NewReader(reqLine), outW)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Serve deadlocked in EOFDrainTimeout while stdout write was blocked")
		}
	})
}

func TestSessionsSendRequiresExplicitText(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	conn := &fakeConn{
		sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true, State: api.StateIdle}},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
	})
	h := startHarness(t, eng)

	// Missing text must be rejected with -32602 and a Try hint.
	resp, _ := h.call(1, "sessions.send", map[string]any{"session": "my-vps/app"})
	if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "Try:") {
		t.Fatalf("missing text = %+v, want -32602 with Try hint", resp.Error)
	}

	// Null text must also be rejected with -32602.
	resp, _ = h.call(2, "sessions.send", map[string]any{"session": "my-vps/app", "text": nil})
	if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "Try:") {
		t.Fatalf("null text = %+v, want -32602 with Try hint", resp.Error)
	}

	// Explicit empty string is accepted to send Enter.
	resp, _ = h.call(3, "sessions.send", map[string]any{"session": "my-vps/app", "text": ""})
	if resp.Error != nil {
		t.Fatalf("explicit empty text error = %+v, want success", resp.Error)
	}
	if conn.sentText != "" || !conn.sentEnter {
		t.Fatalf("sent = (%q, enter=%v), want (\"\", enter=true)", conn.sentText, conn.sentEnter)
	}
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

func TestSessionsStartUsesProfileHostRuleAndFailover(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "[profiles.gpu.sandbox]\nhost = [\"mac1\", \"mac2\"]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	store := client.NewStore(client.Roots{
		ConfigDir:  cfgDir,
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
	mac1 := client.Host{Name: "mac1", SSH: "mac1", WallFloor: api.LevelProcess, Trusted: true}
	mac2 := client.Host{Name: "mac2", SSH: "mac2", WallFloor: api.LevelProcess, Trusted: true}
	if err := store.SaveHosts(context.Background(), []client.Host{mac1, mac2}); err != nil {
		t.Fatal(err)
	}
	connMac1 := &failNewConn{err: &client.UserError{Code: api.CodeNoRoom, Msg: "mac1 full", Kind: client.KindFailed}}
	connMac2 := &fakeConn{}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			if h.Name == "mac1" {
				return connMac1, nil
			}
			return connMac2, nil
		},
	})
	h := startHarness(t, eng)

	resp, _ := h.call(1, "sessions.start", map[string]any{
		"profile": "gpu",
		"dir":     "~/work",
		"name":    "train",
	})
	if resp.Error != nil {
		t.Fatalf("sessions.start profile rule error: %+v", resp.Error)
	}
	var sess schema.Session
	if err := json.Unmarshal(resp.Result, &sess); err != nil {
		t.Fatal(err)
	}
	if sess.Host != "mac2" {
		t.Fatalf("sessions.start chose host %q, want failover to mac2", sess.Host)
	}
	if len(connMac2.startedArgs) != 1 || connMac2.startedArgs[0].Agent != "shell" {
		t.Fatalf("mac2 startedArgs = %+v, want default shell", connMac2.startedArgs)
	}
}

type failNewConn struct {
	fakeConn
	err error
}

func (f *failNewConn) NewSession(_ context.Context, _ client.NewArgs) (*client.Session, error) {
	return nil, f.err
}

type signalPipeWriter struct {
	*io.PipeWriter
	writes     atomic.Int32
	signalAt   int32
	signalOnce sync.Once
	signalled  chan struct{}
}

func (w *signalPipeWriter) Write(p []byte) (int, error) {
	if w.writes.Add(1) == w.signalAt {
		w.signalOnce.Do(func() { close(w.signalled) })
	}
	return w.PipeWriter.Write(p)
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
