package stdioapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

type fakeConn struct {
	mu          sync.Mutex
	sessions    []client.Session
	startedArgs []client.NewArgs
	peekData    []byte
	peekCols    int
	peekRows    int
	sentText    string
	sentEnter   bool
	onList      func(context.Context) ([]client.Session, error)
}

func (f *fakeConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startedArgs = append(f.startedArgs, a)
	s := client.Session{
		ID:        "abcd2345",
		Name:      a.Name,
		Agent:     a.Agent,
		Cwd:       a.Cwd,
		Alive:     true,
		State:     api.StateIdle,
		Cols:      max(a.Cols, 80),
		Rows:      max(a.Rows, 24),
		CreatedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Since:     time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Wall:      &api.WallInfo{Level: a.Wall, Driver: "bwrap"},
	}
	if s.Name == "" {
		s.Name = "app"
	}
	f.sessions = append(f.sessions, s)
	return &s, nil
}

func (f *fakeConn) Close() {}

func (f *fakeConn) HasFeature(string) bool { return true }

func (f *fakeConn) CapProbe(_ context.Context, _ string) (api.CapProbe, error) {
	return api.CapProbe{Bwrap: true}, nil
}

func (f *fakeConn) Sessions(ctx context.Context) ([]client.Session, error) {
	if f.onList != nil {
		return f.onList(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]client.Session, len(f.sessions))
	copy(out, f.sessions)
	return out, nil
}

func (f *fakeConn) Peek(_ context.Context, _ string, _ int) ([]byte, int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peekData, f.peekCols, f.peekRows, nil
}

func (f *fakeConn) SendText(_ context.Context, _, text string, enter bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentText = text
	f.sentEnter = enter
	return nil
}

func (f *fakeConn) Stop(_ context.Context, id string) (*client.StopResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.sessions {
		if f.sessions[i].ID == id {
			f.sessions[i].Alive = false
			f.sessions[i].State = api.StateStopped
			return &client.StopResult{Session: f.sessions[i]}, nil
		}
	}
	return nil, &client.UserError{Code: "session_not_found", Kind: client.KindNotFound, Msg: "missing"}
}

type fakeProvider struct {
	destroyed []string
}

func (p *fakeProvider) Name() string { return "fakeprov" }
func (p *fakeProvider) Create(_ context.Context, _ provider.Request) (client.Host, error) {
	return client.Host{}, errors.New("unused")
}
func (p *fakeProvider) Open(h client.Host) (client.Lifecycle, error) {
	return fakeLifecycle{host: h.Name, p: p}, nil
}

type fakeLifecycle struct {
	host string
	p    *fakeProvider
}

func (l fakeLifecycle) Status(context.Context) (string, error) { return client.MachineStopped, nil }
func (l fakeLifecycle) Start(context.Context) error            { return nil }
func (l fakeLifecycle) Stop(context.Context) error             { return nil }
func (l fakeLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return nil, errors.New("unused")
}
func (l fakeLifecycle) Destroy(context.Context) error {
	l.p.destroyed = append(l.p.destroyed, l.host)
	return nil
}

type wireMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data,omitempty"`
	} `json:"error,omitempty"`
}

type rpcHarness struct {
	t      *testing.T
	inW    *io.PipeWriter
	outR   *io.PipeReader
	lines  chan string
	done   chan error
	cancel context.CancelFunc
}

func startHarness(t *testing.T, eng *engine.Engine) *rpcHarness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(ctx, inR, outW)
		_ = outW.Close()
		done <- err
	}()

	lines := make(chan string, 128)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	h := &rpcHarness{t: t, inW: inW, outR: outR, lines: lines, done: done, cancel: cancel}
	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("server did not stop in time")
		}
		_ = outR.Close()
	})
	return h
}

func (h *rpcHarness) sendRaw(line string) {
	h.t.Helper()
	if _, err := io.WriteString(h.inW, line+"\n"); err != nil {
		h.t.Fatalf("write request: %v", err)
	}
}

func (h *rpcHarness) readRaw() string {
	h.t.Helper()
	select {
	case line, ok := <-h.lines:
		if !ok {
			h.t.Fatalf("stdout closed before message arrived")
		}
		return line
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timed out waiting for JSON-RPC message")
		return ""
	}
}

func (h *rpcHarness) readMsg() (string, wireMsg) {
	h.t.Helper()
	raw := h.readRaw()
	var m wireMsg
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		h.t.Fatalf("invalid JSON line %q: %v", raw, err)
	}
	if m.JSONRPC != "2.0" {
		h.t.Fatalf("jsonrpc = %q, want 2.0 (line=%s)", m.JSONRPC, raw)
	}
	return raw, m
}

func (h *rpcHarness) call(id int, method string, params any) (wireMsg, []wireMsg) {
	h.t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, err := json.Marshal(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.sendRaw(string(raw))

	wantID := fmt.Sprintf("%d", id)
	var notes []wireMsg
	for {
		_, m := h.readMsg()
		if len(m.ID) == 0 && m.Method != "" {
			notes = append(notes, m)
			continue
		}
		if string(m.ID) == wantID {
			return m, notes
		}
		h.t.Fatalf("unexpected response id %s while waiting for %s", string(m.ID), wantID)
	}
}

func newTestStore(t *testing.T, hosts ...client.Host) *client.Store {
	t.Helper()
	dir := t.TempDir()
	store := client.NewStore(client.Roots{
		ConfigDir:  dir + "/config",
		CacheDir:   dir + "/cache",
		StateDir:   dir + "/state",
		HomeDir:    dir + "/home",
		RuntimeDir: dir + "/run",
	})
	if len(hosts) > 0 {
		if err := store.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
	}
	return store
}

func TestDiscoverAndCRUDAndSchemas(t *testing.T) {
	t.Parallel()
	prov := &fakeProvider{}
	store := newTestStore(t,
		client.Host{Name: "my-vps", SSH: "my-vps", WallFloor: api.LevelProcess, Trusted: true},
		client.Host{
			Name:    "box-vm",
			SSH:     "box-vm",
			Machine: &client.Machine{Provider: "fakeprov", ID: "vm-1"},
		},
	)
	conn := &fakeConn{
		peekData: []byte("\x1b[32m$ echo hi\x1b[0m\r\nhi \u202e\r\n"),
		peekCols: 80,
		peekRows: 24,
	}
	evTime := time.Date(2026, 11, 30, 12, 1, 0, 0, time.UTC)
	eng := engine.New(engine.Deps{
		Store:     store,
		Providers: []provider.Provider{prov},
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return conn, nil
		},
		WatchHostEvents: func(ctx context.Context, h client.Host, req api.EventsWatchArgs, onEvent func(api.WatchEvent) error) error {
			if !req.Follow {
				return onEvent(api.WatchEvent{Event: api.EventTurnDone, Host: h.Name, Session: "abcd2345", Time: evTime})
			}
			if err := onEvent(api.WatchEvent{Event: api.EventStateChanged, Host: h.Name, Session: "abcd2345", State: api.StateIdle, Time: evTime}); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		},
	})

	h := startHarness(t, eng)

	// 1. api.discover validates against api_discover schema and marks all methods experimental.
	resp, _ := h.call(1, "api.discover", nil)
	if resp.Error != nil {
		t.Fatalf("api.discover error: %+v", resp.Error)
	}
	if err := schema.Validate("api_discover", resp.Result); err != nil {
		t.Fatalf("api.discover schema invalid: %v\n%s", err, resp.Result)
	}
	var disc schema.APIDiscoverResult
	if err := json.Unmarshal(resp.Result, &disc); err != nil {
		t.Fatal(err)
	}
	if !disc.Experimental || disc.APILevel != 1 || disc.APICompatible != 1 || len(disc.Methods) < 10 {
		t.Fatalf("unexpected discover result: %+v", disc)
	}
	for _, m := range disc.Methods {
		if !m.Experimental || m.Tier != schema.TierExperimental {
			t.Errorf("method %s not marked experimental: %+v", m.Name, m)
		}
	}

	// 2. hosts.list returns canonical snake_case hosts matching api_hosts schema.
	resp, _ = h.call(2, "hosts.list", map[string]any{})
	if resp.Error != nil {
		t.Fatalf("hosts.list error: %+v", resp.Error)
	}
	if err := schema.Validate("api_hosts", resp.Result); err != nil {
		t.Fatalf("hosts.list schema invalid: %v\n%s", err, resp.Result)
	}

	// 3. sessions.start rejects downgrade and expose with -32602 (unknown fields).
	for i, bad := range []map[string]any{
		{"host": "my-vps", "agent": "shell", "downgrade": true},
		{"host": "my-vps", "agent": "shell", "expose": []string{"API_KEY"}},
	} {
		r, _ := h.call(10+i, "sessions.start", bad)
		if r.Error == nil || r.Error.Code != -32602 {
			t.Fatalf("expected -32602 for %v, got %+v", bad, r.Error)
		}
	}

	// 4. sessions.start defaults omitted agent to "shell", succeeds detached and returns valid session schema.
	resp, notes := h.call(3, "sessions.start", map[string]any{
		"host": "my-vps",
		"name": "api-demo",
		"dir":  "~/work",
		"cols": 100,
		"rows": 30,
	})
	if resp.Error != nil {
		t.Fatalf("sessions.start error: %+v", resp.Error)
	}
	if err := schema.Validate("session", resp.Result); err != nil {
		t.Fatalf("sessions.start schema invalid: %v\n%s", err, resp.Result)
	}
	if len(conn.startedArgs) != 1 || conn.startedArgs[0].Agent != "shell" {
		t.Fatalf("startedArgs = %+v, want default agent shell", conn.startedArgs)
	}
	for _, n := range notes {
		if n.Method == "api.progress" {
			if err := schema.Validate("api_progress", n.Params); err != nil {
				t.Errorf("api.progress invalid: %v\n%s", err, n.Params)
			}
		}
	}

	// 5. sessions.list, sessions.show, sessions.peek (untrusted + JSONSafe), sessions.send, sessions.stop.
	resp, _ = h.call(4, "sessions.list", map[string]any{"host": "my-vps"})
	if resp.Error != nil || schema.Validate("api_sessions", resp.Result) != nil {
		t.Fatalf("sessions.list failed: err=%+v res=%s", resp.Error, resp.Result)
	}
	resp, _ = h.call(5, "sessions.show", map[string]any{"session": "my-vps/api-demo"})
	if resp.Error != nil || schema.Validate("session", resp.Result) != nil {
		t.Fatalf("sessions.show failed: err=%+v res=%s", resp.Error, resp.Result)
	}

	// Check raw wire line of sessions.peek escapes bidi override U+202E via api.JSONSafe.
	h.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"sessions.peek","params":{"session":"my-vps/api-demo"}}`)
	rawPeek, peekMsg := h.readMsg()
	if peekMsg.Error != nil {
		t.Fatalf("sessions.peek error: %+v", peekMsg.Error)
	}
	if strings.ContainsRune(rawPeek, '\u202e') {
		t.Errorf("raw peek line contained unescaped U+202E: %q", rawPeek)
	}
	if err := schema.Validate("api_session_peek", peekMsg.Result); err != nil {
		t.Fatalf("sessions.peek schema invalid: %v\n%s", err, peekMsg.Result)
	}
	var peekRes schema.APISessionPeekResult
	if err := json.Unmarshal(peekMsg.Result, &peekRes); err != nil {
		t.Fatal(err)
	}
	if !peekRes.Untrusted || len(peekRes.Lines) < 2 {
		t.Fatalf("peek result = %+v, want untrusted=true with lines", peekRes)
	}

	resp, _ = h.call(7, "sessions.send", map[string]any{"session": "my-vps/api-demo", "text": "echo ok", "no_enter": false})
	if resp.Error != nil || schema.Validate("session", resp.Result) != nil {
		t.Fatalf("sessions.send failed: err=%+v res=%s", resp.Error, resp.Result)
	}
	if conn.sentText != "echo ok" || !conn.sentEnter {
		t.Errorf("sent = (%q, enter=%v)", conn.sentText, conn.sentEnter)
	}

	// 6. events.watch snapshot and live follow + events.event + events.unwatch.
	resp, _ = h.call(8, "events.watch", map[string]any{"host": "my-vps", "follow": false})
	if resp.Error != nil || schema.Validate("api_events_watch", resp.Result) != nil {
		t.Fatalf("events.watch snapshot failed: err=%+v res=%s", resp.Error, resp.Result)
	}
	resp, _ = h.call(9, "events.watch", map[string]any{"host": "my-vps", "follow": true})
	if resp.Error != nil || schema.Validate("api_events_watch", resp.Result) != nil {
		t.Fatalf("events.watch follow failed: err=%+v res=%s", resp.Error, resp.Result)
	}
	var watchRes schema.APIEventsWatchResult
	if err := json.Unmarshal(resp.Result, &watchRes); err != nil {
		t.Fatal(err)
	}
	if !watchRes.Following || watchRes.SubscriptionID == "" {
		t.Fatalf("watch follow result = %+v", watchRes)
	}
	// First live events.event arrives AFTER response.
	_, evMsg := h.readMsg()
	if evMsg.Method != "events.event" {
		t.Fatalf("expected events.event notification, got %+v", evMsg)
	}
	if err := schema.Validate("api_event", evMsg.Params); err != nil {
		t.Fatalf("events.event params invalid: %v\n%s", err, evMsg.Params)
	}
	resp, _ = h.call(15, "events.unwatch", map[string]any{"subscription_id": watchRes.SubscriptionID})
	if resp.Error != nil || schema.Validate("api_events_unwatch", resp.Result) != nil {
		t.Fatalf("events.unwatch failed: err=%+v res=%s", resp.Error, resp.Result)
	}

	// 7. sessions.stop stops the session cleanly.
	resp, _ = h.call(16, "sessions.stop", map[string]any{"session": "my-vps/api-demo"})
	if resp.Error != nil || schema.Validate("session", resp.Result) != nil {
		t.Fatalf("sessions.stop failed: err=%+v res=%s", resp.Error, resp.Result)
	}

	// 8. hosts.remove with destroy=true without confirm returns -32000 needs_answer (exit 4, field="confirm").
	resp, _ = h.call(17, "hosts.remove", map[string]any{"host": "box-vm", "destroy": true})
	if resp.Error == nil || resp.Error.Code != -32000 {
		t.Fatalf("hosts.remove destroy without confirm: got %+v, want -32000", resp.Error)
	}
	var se schema.Error
	if err := json.Unmarshal(resp.Error.Data, &se); err != nil {
		t.Fatalf("decode schema.Error: %v (%s)", err, resp.Error.Data)
	}
	if se.Code != "needs_answer" || se.Kind != "needs_answer" || se.Exit != 4 {
		t.Fatalf("schema.Error = %+v, want needs_answer exit 4", se)
	}
	var na engine.NeedsAnswerData
	if err := json.Unmarshal(se.Data, &na); err != nil || na.Field != "confirm" {
		t.Fatalf("NeedsAnswerData = %+v (err=%v), want field=confirm", na, err)
	}

	// Retrying with confirm="box-vm" succeeds and validates against host_rm.
	resp, _ = h.call(18, "hosts.remove", map[string]any{"host": "box-vm", "destroy": true, "confirm": "box-vm"})
	if resp.Error != nil {
		t.Fatalf("hosts.remove with confirm failed: %+v", resp.Error)
	}
	if err := schema.Validate("host_rm", resp.Result); err != nil {
		t.Fatalf("hosts.remove host_rm invalid: %v\n%s", err, resp.Result)
	}
}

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

type failOnceWriter struct {
	mu     sync.Mutex
	failed bool
	w      io.Writer
	err    error
	onFail chan struct{}
}

func (f *failOnceWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.failed {
		f.failed = true
		if f.onFail != nil {
			close(f.onFail)
		}
		return 0, f.err
	}
	return f.w.Write(p)
}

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
	// the subscription is cancelled immediately without leaking a slot even while
	// stdin remains open.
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
	lines := make(chan string, 32)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	// First watch response write fails; wait for the failed write, then verify
	// all MaxSubscriptions slots remain available.
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"events.watch","params":{"host":"my-vps","follow":true}}`+"\n")
	select {
	case <-writeFailed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for failed watch write")
	}
	for i := range stdioapi.MaxSubscriptions {
		_, _ = fmt.Fprintf(inW, `{"jsonrpc":"2.0","id":%d,"method":"events.watch","params":{"host":"my-vps","follow":true}}`+"\n", 100+i)
		select {
		case line := <-lines:
			if strings.Contains(line, `"too_many_subscriptions"`) {
				t.Fatalf("leaked subscription slot on failed write at i=%d: %s", i, line)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for subscription %d", i)
		}
	}
	_ = inW.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("broken stdout Serve returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve hung after writeResult failed on broken stdout")
	}
	_ = outR.Close()
}

func TestStdinEOFLetsInFlightRequestsFinish(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	inHandler := make(chan struct{})
	releaseHandler := make(chan struct{})
	conn := &fakeConn{
		sessions: []client.Session{{
			ID: "abcd2345", Name: "work", Agent: "claude", Alive: true, State: api.StateIdle,
		}},
		onList: func(ctx context.Context) ([]client.Session, error) {
			close(inHandler)
			select {
			case <-releaseHandler:
				return []client.Session{{
					ID: "abcd2345", Name: "work", Agent: "claude", Alive: true, State: api.StateIdle,
				}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return conn, nil
		},
	})

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	serveDone := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
		serveDone <- err
	}()

	// Write one request, wait until its handler is running, then close stdin (EOF).
	reqLine := `{"jsonrpc":"2.0","id":3,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
	if _, err := io.WriteString(inW, reqLine); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-inHandler:
	case <-time.After(3 * time.Second):
		t.Fatal("sessions.list handler did not start")
	}
	// Close stdin while the request is still in flight.
	if err := inW.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}

	// Hold the handler briefly after EOF, then release it.
	time.Sleep(80 * time.Millisecond)
	close(releaseHandler)

	rawOut, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	select {
	case serr := <-serveDone:
		if serr != nil {
			t.Fatalf("Serve returned %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit after in-flight request finished")
	}

	lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d stdout lines (%q), want 1 response line", len(lines), string(rawOut))
	}
	var msg wireMsg
	if err := json.Unmarshal([]byte(lines[0]), &msg); err != nil {
		t.Fatalf("invalid JSON response %q: %v", lines[0], err)
	}
	if msg.Error != nil {
		t.Fatalf("unexpected RPC error after stdin EOF: %+v", msg.Error)
	}
	var res schema.APISessionListResult
	if err := json.Unmarshal(msg.Result, &res); err != nil {
		t.Fatalf("decode APISessionListResult: %v (%s)", err, msg.Result)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].Error != "" || len(res.Hosts[0].Sessions) != 1 || res.Hosts[0].Sessions[0].ID != "abcd2345" {
		t.Fatalf("sessions.list after stdin EOF = %+v, want 1 session with no error", res)
	}
}

func TestStdinEOFDrainCancelsOnParentContextAndTimeout(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	t.Run("parent_ctx_cancels_immediately_during_drain", func(t *testing.T) {
		t.Parallel()
		started := make(chan struct{})
		conn := &fakeConn{
			onList: func(ctx context.Context) ([]client.Session, error) {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
				return conn, nil
			},
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		reqLine := `{"jsonrpc":"2.0","id":1,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(ctx, strings.NewReader(reqLine), io.Discard)
		}()

		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("handler did not start")
		}
		// Stdin is already at EOF via strings.NewReader; handler must stay alive until ctx cancels.
		select {
		case err := <-done:
			t.Fatalf("Serve exited prematurely on stdin EOF before ctx cancel: %v", err)
		case <-time.After(60 * time.Millisecond):
		}

		// Simulating SIGINT/SIGTERM cancels in-flight requests immediately.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not cancel in-flight request when parent ctx cancelled")
		}
	})

	t.Run("drain_timeout_bounds_stuck_request", func(t *testing.T) {
		t.Parallel()
		conn := &fakeConn{
			onList: func(ctx context.Context) ([]client.Session, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
				return conn, nil
			},
		})
		reqLine := `{"jsonrpc":"2.0","id":2,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 100 * time.Millisecond
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(context.Background(), strings.NewReader(reqLine), io.Discard)
		}()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve ignored EOFDrainTimeout on stuck request")
		}
	})
}
