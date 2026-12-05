package stdioapi_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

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
	resp, _ = h.call(4, "sessions.list", map[string]any{"host": "my-vps", "limit": 1})
	if resp.Error != nil || schema.Validate("api_sessions", resp.Result) != nil {
		t.Fatalf("sessions.list failed: err=%+v res=%s", resp.Error, resp.Result)
	}
	if badLim, _ := h.call(401, "sessions.list", map[string]any{"host": "my-vps", "limit": -1}); badLim.Error == nil || badLim.Error.Code != -32602 {
		t.Fatalf("sessions.list limit=-1 = %+v, want -32602", badLim.Error)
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
