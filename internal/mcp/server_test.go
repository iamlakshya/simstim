package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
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
	policy      api.PolicySnapshot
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

func (f *fakeConn) Sessions(_ context.Context) ([]client.Session, error) {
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
	return nil, &client.UserError{Code: "session_not_found", Kind: client.KindNotFound, Msg: "missing session"}
}

func (f *fakeConn) PolicyList(_ context.Context, _ string) (api.PolicySnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policy, nil
}

func newTestStore(t *testing.T, hosts ...client.Host) *client.Store {
	t.Helper()
	dir := t.TempDir()
	store := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
	if len(hosts) > 0 {
		if err := store.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
	}
	return store
}

func connectInMemory(t *testing.T, srv *internalmcp.Server, opts *sdkmcp.ClientOptions) *sdkmcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	st, ct := sdkmcp.NewInMemoryTransports()
	ss, err := srv.MCPServer().Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0.0"}, opts)
	cs, err := cli.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func decodeStructuredError(t *testing.T, res *sdkmcp.CallToolResult) schema.Error {
	t.Helper()
	if !res.IsError {
		t.Fatalf("expected isError=true, got %+v", res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured error: %v", err)
	}
	var se schema.Error
	if err := json.Unmarshal(raw, &se); err != nil {
		t.Fatalf("unmarshal structured error: %v (raw=%s)", err, raw)
	}
	if se.Code == "" || se.Kind == "" || se.Message == "" || se.Try == "" || se.Exit == 0 {
		t.Errorf("incomplete schema.Error: %+v", se)
	}
	if len(res.Content) == 0 {
		t.Errorf("error result missing text content")
	}
	return se
}

func mustMarshalStructured(t *testing.T, res *sdkmcp.CallToolResult, schemaName string) []byte {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool returned isError=true: content=%+v structured=%+v", res.Content, res.StructuredContent)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := schema.Validate(schemaName, raw); err != nil {
		t.Fatalf("StructuredContent failed schema %q: %v\n%s", schemaName, err, raw)
	}
	return raw
}

func TestListToolsContractAndSecurityBoundaries(t *testing.T) {
	t.Parallel()
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
	cs := connectInMemory(t, srv, nil)

	initRes := cs.InitializeResult()
	if initRes.ServerInfo == nil || initRes.ServerInfo.Name != brand.Name || initRes.ServerInfo.Version != "0.2.0-test" {
		t.Fatalf("unexpected server info: %+v", initRes.ServerInfo)
	}
	if !strings.Contains(strings.ToLower(initRes.Instructions), "untrusted") ||
		!strings.Contains(strings.ToLower(initRes.Instructions), "confirm") ||
		!strings.Contains(strings.ToLower(initRes.Instructions), "stdio") {
		t.Errorf("server instructions missing key warnings: %q", initRes.Instructions)
	}

	listed, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	metas := srv.Tools()
	if len(listed.Tools) != len(metas) || len(listed.Tools) != 9 {
		t.Fatalf("listed %d tools (meta %d), want 9", len(listed.Tools), len(metas))
	}
	byName := make(map[string]*sdkmcp.Tool, len(listed.Tools))
	for _, tool := range listed.Tools {
		byName[tool.Name] = tool
	}

	// Verify every tool has input/output schemas, accurate annotations, and
	// untrusted-output warnings where agent-written text can appear.
	for _, meta := range metas {
		tool, ok := byName[meta.Name]
		if !ok {
			t.Errorf("missing tool %q in ListTools", meta.Name)
			continue
		}
		if tool.InputSchema == nil {
			t.Errorf("%s: missing InputSchema", meta.Name)
		}
		if tool.OutputSchema == nil {
			t.Errorf("%s: missing OutputSchema", meta.Name)
		} else {
			rawSchema, _ := json.Marshal(tool.OutputSchema)
			var doc map[string]any
			if err := json.Unmarshal(rawSchema, &doc); err != nil {
				t.Errorf("%s: invalid OutputSchema JSON: %v", meta.Name, err)
			}
			wantID := schema.SchemaID(meta.OutputSchemaName, schema.Version)
			if doc["$id"] != wantID {
				t.Errorf("%s: OutputSchema $id = %v, want %q", meta.Name, doc["$id"], wantID)
			}
		}
		if tool.Annotations == nil {
			t.Errorf("%s: missing Annotations", meta.Name)
		} else if tool.Annotations.ReadOnlyHint != meta.ReadOnly {
			t.Errorf("%s: ReadOnlyHint = %v, want %v", meta.Name, tool.Annotations.ReadOnlyHint, meta.ReadOnly)
		}
		if meta.UntrustedOutput && !strings.Contains(strings.ToLower(tool.Description), "untrusted") {
			t.Errorf("%s: agent-output tool description missing untrusted warning: %q", meta.Name, tool.Description)
		}
		if meta.RequiresConfirm && !strings.Contains(strings.ToLower(tool.Description), "confirm") {
			t.Errorf("%s: write tool description missing confirmation requirement: %q", meta.Name, tool.Description)
		}
	}

	// Verify no tool widens walls, policies or trust, handles secrets, or attaches.
	forbiddenSubstrings := []string{"attach", "policy", "hold", "secret", "downgrade", "host_set", "hosts_set", "hosts_rm", "hosts_remove"}
	for _, tool := range listed.Tools {
		for _, bad := range forbiddenSubstrings {
			if strings.Contains(tool.Name, bad) {
				t.Errorf("forbidden tool exposed via MCP: %q (matched %q)", tool.Name, bad)
			}
		}
	}

	// Verify sessions_start input schema omits every widening parameter.
	startTool := byName["sessions_start"]
	rawInput, _ := json.Marshal(startTool.InputSchema)
	var startInput struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(rawInput, &startInput); err != nil {
		t.Fatalf("decode sessions_start input schema: %v", err)
	}
	for _, forbiddenArg := range []string{"downgrade", "allow", "preset", "profile", "secrets", "ssh_keys", "expose", "setup_script"} {
		if _, exists := startInput.Properties[forbiddenArg]; exists {
			t.Errorf("sessions_start exposes widening argument %q", forbiddenArg)
		}
	}

	// Verify sessions_send wait description matches client.ParseWaitTarget states.
	sendTool := byName["sessions_send"]
	rawSendInput, _ := json.Marshal(sendTool.InputSchema)
	var sendInput struct {
		Properties map[string]struct {
			Description string `json:"description"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(rawSendInput, &sendInput); err != nil {
		t.Fatalf("decode sessions_send input schema: %v", err)
	}
	waitDesc := sendInput.Properties["wait"].Description
	for _, want := range []string{"idle", "needs_input", "ended", "running"} {
		if !strings.Contains(waitDesc, want) {
			t.Errorf("sessions_send wait description %q missing valid state %q", waitDesc, want)
		}
	}
	for _, bad := range []string{"working", "done", "failed"} {
		if strings.Contains(waitDesc, bad) {
			t.Errorf("sessions_send wait description %q advertises invalid state %q", waitDesc, bad)
		}
	}
}

func TestReadToolsEndToEndAndNoWakeAndUntrusted(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	fc := &fakeConn{
		sessions: []client.Session{{
			ID:        "abcd2345",
			Name:      "app",
			Agent:     "shell",
			Cwd:       "/work",
			Alive:     true,
			State:     api.StateIdle,
			Cols:      80,
			Rows:      24,
			CreatedAt: now,
			Since:     now,
			Wall:      &api.WallInfo{Level: "process", Driver: "bwrap"},
		}},
		peekData: []byte("hello from agent\r\n"),
		peekCols: 80,
		peekRows: 24,
		policy: api.PolicySnapshot{
			Preset:  "balanced",
			Unknown: "ask",
		},
	}

	var mu sync.Mutex
	var wakeFlags []bool
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(ctx context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			mu.Lock()
			wakeFlags = append(wakeFlags, client.WakeAllowed(ctx))
			mu.Unlock()
			return fc, nil
		},
		WatchHostEvents: func(ctx context.Context, h client.Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
			mu.Lock()
			wakeFlags = append(wakeFlags, client.WakeAllowed(ctx))
			mu.Unlock()
			return emit(api.WatchEvent{
				Event:   api.EventStateChanged,
				Host:    h.Name,
				Session: "abcd2345",
				Name:    "app",
				State:   api.StateIdle,
				Time:    now,
			})
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")
	cs := connectInMemory(t, srv, nil)
	ctx := context.Background()

	// 1. hosts_list works with nil and empty arguments.
	for _, args := range []any{nil, map[string]any{}} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "hosts_list", Arguments: args})
		if err != nil {
			t.Fatalf("hosts_list(%v): %v", args, err)
		}
		raw := mustMarshalStructured(t, res, "api_hosts")
		var hl schema.APIHostListResult
		if err := json.Unmarshal(raw, &hl); err != nil || len(hl.Hosts) != 1 || hl.Hosts[0].Name != "box" {
			t.Fatalf("hosts_list decoded = %+v (err=%v)", hl, err)
		}
	}

	// 2. sessions_list.
	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_list", Arguments: map[string]any{"host": "box"}})
	if err != nil {
		t.Fatalf("sessions_list: %v", err)
	}
	raw := mustMarshalStructured(t, res, "api_sessions")
	var sl schema.APISessionListResult
	if err := json.Unmarshal(raw, &sl); err != nil || len(sl.Hosts) != 1 || len(sl.Hosts[0].Sessions) != 1 {
		t.Fatalf("sessions_list decoded = %+v (err=%v)", sl, err)
	}

	// 3. sessions_show.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_show", Arguments: map[string]any{"session": "box/abcd2345"}})
	if err != nil {
		t.Fatalf("sessions_show: %v", err)
	}
	raw = mustMarshalStructured(t, res, "session")
	var shown schema.Session
	if err := json.Unmarshal(raw, &shown); err != nil || shown.Address != "box/abcd2345" || shown.Policy == nil || shown.Policy.Preset != "balanced" {
		t.Fatalf("sessions_show decoded = %+v (err=%v)", shown, err)
	}

	// 4. sessions_peek returns untrusted=true and rendered screen lines.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_peek", Arguments: map[string]any{"session": "box/abcd2345"}})
	if err != nil {
		t.Fatalf("sessions_peek: %v", err)
	}
	raw = mustMarshalStructured(t, res, "api_session_peek")
	var peeked schema.APISessionPeekResult
	if err := json.Unmarshal(raw, &peeked); err != nil || !peeked.Untrusted || len(peeked.Lines) != 24 || peeked.Lines[0] != "hello from agent" {
		t.Fatalf("sessions_peek decoded = %+v (err=%v)", peeked, err)
	}

	// 5. events_list returns snapshot events without following.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "events_list", Arguments: map[string]any{"host": "box", "limit": 5}})
	if err != nil {
		t.Fatalf("events_list: %v", err)
	}
	raw = mustMarshalStructured(t, res, "api_events_watch")
	var evRes schema.APIEventsWatchResult
	if err := json.Unmarshal(raw, &evRes); err != nil || evRes.Following || len(evRes.Events) != 1 || evRes.Events[0].Session != "abcd2345" {
		t.Fatalf("events_list decoded = %+v (err=%v)", evRes, err)
	}

	// 6. config_check reports valid config, then catches an invalid config.toml.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "config_check", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("config_check: %v", err)
	}
	raw = mustMarshalStructured(t, res, "config_check")
	var chk schema.ConfigCheckResult
	if err := json.Unmarshal(raw, &chk); err != nil || !chk.OK {
		t.Fatalf("config_check valid = %+v (err=%v)", chk, err)
	}
	if err := os.MkdirAll(filepath.Dir(store.SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.SettingsPath(), []byte("unknown_flag = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "config_check", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("config_check invalid: %v", err)
	}
	raw = mustMarshalStructured(t, res, "config_check")
	if err := json.Unmarshal(raw, &chk); err != nil || chk.OK || len(chk.Findings) == 0 {
		t.Fatalf("config_check invalid = %+v (err=%v)", chk, err)
	}

	// None of the read tools may allow waking a stopped host.
	mu.Lock()
	defer mu.Unlock()
	if len(wakeFlags) == 0 {
		t.Fatal("expected read tools to dial host")
	}
	for i, allowed := range wakeFlags {
		if allowed {
			t.Errorf("read dial #%d allowed waking a stopped host", i)
		}
	}
}

func TestWriteToolsConfirmAndRefuseWideningAndProgress(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	fc := &fakeConn{}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")

	var progMu sync.Mutex
	var progressNotes []*sdkmcp.ProgressNotificationParams
	cs := connectInMemory(t, srv, &sdkmcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			progMu.Lock()
			progressNotes = append(progressNotes, req.Params)
			progMu.Unlock()
		},
	})
	ctx := context.Background()

	// 1. Unknown widening arguments are rejected by InputSchema validation.
	for _, bad := range []map[string]any{
		{"host": "box", "confirm": true, "downgrade": true},
		{"host": "box", "confirm": true, "allow": []string{"example.com"}},
		{"host": "box", "confirm": true, "preset": "open"},
		{"host": "box", "confirm": true, "secrets": []string{"API_KEY"}},
		{"host": "box", "confirm": true, "setup_script": true},
	} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_start", Arguments: bad})
		if err != nil {
			t.Fatalf("sessions_start(%v) protocol err: %v", bad, err)
		}
		if !res.IsError {
			t.Errorf("sessions_start(%v) succeeded, want IsError=true", bad)
		}
	}

	// 2. wall="none" and wall="plain" are refused BEFORE confirmation.
	for _, w := range []string{"none", "plain", "NONE"} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "sessions_start",
			Arguments: map[string]any{"host": "box", "wall": w},
		})
		if err != nil {
			t.Fatalf("sessions_start wall=%s: %v", w, err)
		}
		se := decodeStructuredError(t, res)
		if se.Code != "wall_widening_refused" || se.Kind != "refused" || se.Exit != 5 {
			t.Errorf("wall=%s error = %+v, want wall_widening_refused/refused/5", w, se)
		}
	}

	// 3. sessions_start without confirm=true fails with needs_answer (exit 4, field=confirm).
	for _, args := range []map[string]any{
		{"host": "box", "name": "work"},
		{"host": "box", "name": "work", "confirm": false},
	} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_start", Arguments: args})
		if err != nil {
			t.Fatalf("sessions_start unconfirmed: %v", err)
		}
		se := decodeStructuredError(t, res)
		if se.Code != "needs_answer" || se.Kind != "needs_answer" || se.Exit != 4 {
			t.Fatalf("unconfirmed sessions_start = %+v, want needs_answer/4", se)
		}
		var nad engine.NeedsAnswerData
		if err := json.Unmarshal(se.Data, &nad); err != nil || nad.Field != "confirm" || nad.Target != "box" {
			t.Fatalf("needs_answer data = %+v (err=%v)", nad, err)
		}
	}
	if len(fc.startedArgs) != 0 {
		t.Fatalf("unconfirmed sessions_start unexpectedly started %d sessions", len(fc.startedArgs))
	}

	// 4. Confirmed sessions_start with a progress token succeeds, emits progress,
	//    and keeps walls/policy strict (setup skipped, no allow/preset/secrets).
	startParams := &sdkmcp.CallToolParams{
		Name: "sessions_start",
		Arguments: map[string]any{
			"host":    "box",
			"name":    "work",
			"argv":    []string{"/bin/sh"},
			"wall":    "process",
			"deny":    []string{"evil.example"},
			"memory":  "512M",
			"confirm": true,
		},
	}
	startParams.SetProgressToken("tok-start-1")
	res, err := cs.CallTool(ctx, startParams)
	if err != nil {
		t.Fatalf("confirmed sessions_start: %v", err)
	}
	raw := mustMarshalStructured(t, res, "session")
	var started schema.Session
	if err := json.Unmarshal(raw, &started); err != nil || started.Address != "box/abcd2345" {
		t.Fatalf("started session = %+v (err=%v)", started, err)
	}
	if len(fc.startedArgs) != 1 || fc.startedArgs[0].Setup != "skip" || fc.startedArgs[0].Wall != "process" {
		t.Fatalf("unexpected startedArgs: %+v", fc.startedArgs)
	}
	progMu.Lock()
	gotProgress := append([]*sdkmcp.ProgressNotificationParams(nil), progressNotes...)
	progMu.Unlock()
	if len(gotProgress) < 2 {
		t.Errorf("got %d MCP progress notifications during sessions_start, want >= 2", len(gotProgress))
	}
	for i, n := range gotProgress {
		if n.ProgressToken != "tok-start-1" {
			t.Errorf("progress[%d] token = %v, want tok-start-1", i, n.ProgressToken)
		}
		if i > 0 && n.Progress <= gotProgress[i-1].Progress {
			t.Errorf("progress not strictly increasing: %v -> %v", gotProgress[i-1].Progress, n.Progress)
		}
	}

	// 5. sessions_send refuses unconfirmed or mismatched confirm, then succeeds when confirmed.
	for _, args := range []map[string]any{
		{"session": "box/abcd2345", "text": "echo hi"},
		{"session": "box/abcd2345", "text": "echo hi", "confirm": "box/other"},
	} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_send", Arguments: args})
		if err != nil {
			t.Fatalf("unconfirmed sessions_send: %v", err)
		}
		se := decodeStructuredError(t, res)
		if se.Code != "needs_answer" || se.Exit != 4 {
			t.Fatalf("unconfirmed sessions_send = %+v", se)
		}
	}
	if fc.sentText != "" {
		t.Fatalf("unconfirmed sessions_send still wrote %q", fc.sentText)
	}
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "sessions_send",
		Arguments: map[string]any{
			"session": "box/abcd2345",
			"text":    "echo confirmed",
			"confirm": "box/abcd2345",
		},
	})
	if err != nil {
		t.Fatalf("confirmed sessions_send: %v", err)
	}
	mustMarshalStructured(t, res, "session")
	if fc.sentText != "echo confirmed" || !fc.sentEnter {
		t.Fatalf("sentText=%q sentEnter=%v", fc.sentText, fc.sentEnter)
	}
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "sessions_send",
		Arguments: map[string]any{
			"session": "box/abcd2345",
			"text":    "echo badwait",
			"wait":    "done",
			"confirm": "box/abcd2345",
		},
	})
	if err != nil {
		t.Fatalf("sessions_send invalid wait: %v", err)
	}
	se := decodeStructuredError(t, res)
	if se.Code != "bad_value" || se.Kind != "usage" || se.Exit != 2 {
		t.Fatalf("sessions_send invalid wait error = %+v, want bad_value/usage/2", se)
	}

	// 6. sessions_stop refuses unconfirmed or mismatched confirm, then succeeds when confirmed.
	for _, args := range []map[string]any{
		{"session": "box/abcd2345"},
		{"session": "box/abcd2345", "confirm": "box/wrong"},
	} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sessions_stop", Arguments: args})
		if err != nil {
			t.Fatalf("unconfirmed sessions_stop: %v", err)
		}
		se := decodeStructuredError(t, res)
		if se.Code != "needs_answer" || se.Exit != 4 {
			t.Fatalf("unconfirmed sessions_stop = %+v", se)
		}
	}
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "sessions_stop",
		Arguments: map[string]any{
			"session": "box/abcd2345",
			"confirm": "box/abcd2345",
		},
	})
	if err != nil {
		t.Fatalf("confirmed sessions_stop: %v", err)
	}
	raw = mustMarshalStructured(t, res, "session")
	var stopped schema.Session
	if err := json.Unmarshal(raw, &stopped); err != nil || stopped.State != "stopped" {
		t.Fatalf("stopped session = %+v (err=%v)", stopped, err)
	}
}

type teeWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	w   io.Writer
}

func (tw *teeWriter) Write(p []byte) (int, error) {
	tw.mu.Lock()
	tw.buf.Write(p)
	tw.mu.Unlock()
	return tw.w.Write(p)
}

func TestStructuredErrorsAndJSONSafeStdioTransport(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	fc := &fakeConn{
		sessions: []client.Session{{
			ID:        "abcd2345",
			Name:      "bidi-\u202e-name",
			Agent:     "shell",
			Alive:     true,
			State:     api.StateIdle,
			Cols:      80,
			Rows:      24,
			CreatedAt: now,
			Since:     now,
		}},
		peekData: []byte("safe screen\r\n"),
		peekCols: 80,
		peekRows: 24,
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	tap := &teeWriter{w: outW}

	serveDone := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, tap)
		_ = outW.Close()
		serveDone <- err
	}()

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "stdio-test-client", Version: "1.0.0"}, nil)
	cs, err := cli.Connect(context.Background(), &sdkmcp.IOTransport{
		Reader: outR,
		Writer: inW,
	}, nil)
	if err != nil {
		t.Fatalf("client stdio connect: %v", err)
	}

	// Missing session returns structured schema.Error with exit 3.
	res, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sessions_show",
		Arguments: map[string]any{"session": "box/missing"},
	})
	if err != nil {
		t.Fatalf("sessions_show missing protocol err: %v", err)
	}
	se := decodeStructuredError(t, res)
	if se.Kind != "not_found" || se.Exit != 3 {
		t.Fatalf("missing session error = %+v, want not_found/3", se)
	}

	// Show with bidi override in session name escapes U+202E on the wire while
	// preserving the decoded value.
	res, err = cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sessions_show",
		Arguments: map[string]any{"session": "box/abcd2345"},
	})
	if err != nil {
		t.Fatalf("sessions_show bidi: %v", err)
	}
	raw := mustMarshalStructured(t, res, "session")
	var shown schema.Session
	if err := json.Unmarshal(raw, &shown); err != nil || !strings.Contains(shown.Name, "\u202e") {
		t.Fatalf("shown bidi = %+v (err=%v)", shown, err)
	}

	// Close client stdin -> Serve must exit cleanly with nil error.
	if err := cs.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error on clean EOF: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after client closed stdin")
	}

	tap.mu.Lock()
	wire := tap.buf.String()
	tap.mu.Unlock()
	if strings.Contains(wire, "\u202e") {
		t.Errorf("raw unescaped bidi U+202E leaked to stdout wire: %q", wire)
	}
	if !strings.Contains(wire, `\u202e`) {
		t.Errorf("expected escaped \\u202e on stdout wire: %q", wire)
	}
}

func TestCancelContextStopsServeCleanly(t *testing.T) {
	t.Parallel()
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	_, outW := io.Pipe()
	defer func() { _ = outW.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve after cancel returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not exit after context cancellation")
	}
}
