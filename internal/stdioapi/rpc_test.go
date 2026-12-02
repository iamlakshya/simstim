package stdioapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

func TestServeParentCancelUnblocksInlineStdoutWrite(t *testing.T) {
	t.Parallel()
	outR, outW := io.Pipe()
	defer outR.Close()

	srv := stdioapi.New(engine.New(engine.Deps{}), "0.2.0-test", "1.0")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, strings.NewReader("{}\n"), outW)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve on cancelled blocked inline write = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		_ = outR.Close()
		t.Fatal("Serve stayed blocked on inline stdout write after parent cancellation")
	}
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

type blockingNonCloserReader struct {
	mu      sync.Mutex
	closed  bool
	unblock chan struct{}
	exited  chan struct{}
}

func (r *blockingNonCloserReader) Read(_ []byte) (int, error) {
	<-r.unblock
	close(r.exited)
	return 0, io.EOF
}

func (r *blockingNonCloserReader) interrupt() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.unblock)
	}
	r.mu.Unlock()
}

func TestServeInterruptInputJoinsReaderGoroutine(t *testing.T) {
	t.Parallel()
	r := &blockingNonCloserReader{
		unblock: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	srv := stdioapi.New(engine.New(engine.Deps{}), "0.2.0-test", "1.0")
	srv.InterruptInput = r.interrupt

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, r, io.Discard)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		r.interrupt()
		t.Fatal("Serve did not return after cancel with InterruptInput")
	}
	select {
	case <-r.exited:
	default:
		t.Fatal("Serve returned before InterruptInput reader goroutine exited")
	}
}

func TestSessionsSendEmbeddedWireParamsValidation(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})
	fc := &fakeConn{
		sessions: []client.Session{{ID: "abcd2345", Name: "app", Alive: true, Cols: 80, Rows: 24}},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	h := startHarness(t, eng)

	// Missing text must be rejected.
	r, _ := h.call(1, "sessions.send", map[string]any{"session": "my-vps/abcd2345"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("missing text response = %+v, want -32602", r)
	}
	// Unknown field must still be rejected by DisallowUnknownFields.
	r, _ = h.call(2, "sessions.send", map[string]any{"session": "my-vps/abcd2345", "text": "hi", "unknown_field": true})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("unknown field response = %+v, want -32602", r)
	}
	// Empty text + no_enter succeeds and forwards embedded fields.
	r, _ = h.call(3, "sessions.send", map[string]any{"session": "my-vps/abcd2345", "text": "", "no_enter": true})
	if r.Error != nil {
		t.Fatalf("empty text send failed: %+v", r.Error)
	}
	if fc.sentText != "" || fc.sentEnter {
		t.Fatalf("sentText=%q sentEnter=%v, want \"\" / false", fc.sentText, fc.sentEnter)
	}
}
