package mcp_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
)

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

	// 1. Unknown widening arguments are rejected with the canonical structured error.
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
		se := decodeStructuredError(t, res)
		if se.Code != "invalid_argument" || se.Kind != "usage" || se.Exit != 2 {
			t.Errorf("sessions_start(%v) error = %+v, want invalid_argument/usage/2", bad, se)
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

func TestSessionsStartHonoursHostRulesAndFailover(t *testing.T) {
	t.Parallel()
	store := newTestStore(t,
		client.Host{Name: "default-box", SSH: "default-box.internal", WallFloor: api.LevelProcess, Trusted: true},
		client.Host{Name: "gpu-box", SSH: "gpu-box.internal", WallFloor: api.LevelProcess, Trusted: true},
		client.Host{Name: "cpu-box", SSH: "cpu-box.internal", WallFloor: api.LevelProcess, Trusted: true},
	)
	if err := os.MkdirAll(filepath.Dir(store.SettingsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "default_host = \"default-box\"\n\n[sandbox]\nprofile = \"work\"\n\n[profiles.work.sandbox]\nhost = [\"gpu-box\", \"cpu-box\"]\n"
	if err := os.WriteFile(store.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var dialMu sync.Mutex
	var dialed []string
	fcDefault := &fakeConn{}
	fcGPU := &fakeConn{
		newErr: &client.UserError{Code: api.CodeNoRoom, Msg: "gpu-box has no room", Kind: client.KindFailed, Hint: "Try another host."},
	}
	fcCPU := &fakeConn{}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			dialMu.Lock()
			dialed = append(dialed, h.Name)
			dialMu.Unlock()
			switch h.Name {
			case "gpu-box":
				return fcGPU, nil
			case "cpu-box":
				return fcCPU, nil
			default:
				return fcDefault, nil
			}
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")
	cs := connectInMemory(t, srv, nil)
	ctx := context.Background()

	// Unconfirmed start with omitted host must surface the configured rule targets, not default-box.
	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_start",
		Arguments: map[string]any{"name": "work"},
	})
	if err != nil {
		t.Fatalf("unconfirmed rule start: %v", err)
	}
	se := decodeStructuredError(t, res)
	if se.Code != "needs_answer" || se.Exit != 4 {
		t.Fatalf("unconfirmed rule start error = %+v, want needs_answer/4", se)
	}
	var nad engine.NeedsAnswerData
	if err := json.Unmarshal(se.Data, &nad); err != nil || nad.Target != "gpu-box, cpu-box" {
		t.Fatalf("unconfirmed needs_answer data = %+v (err=%v), want Target=\"gpu-box, cpu-box\"", nad, err)
	}

	// Confirmed start fails over from gpu-box (no_room) to cpu-box and uses agents.DefaultShell().
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_start",
		Arguments: map[string]any{"name": "work", "confirm": true},
	})
	if err != nil {
		t.Fatalf("confirmed rule start: %v", err)
	}
	raw := mustMarshalStructured(t, res, "session")
	var started schema.Session
	if err := json.Unmarshal(raw, &started); err != nil || started.Address != "cpu-box/abcd2345" {
		t.Fatalf("started session = %+v (err=%v), want cpu-box/abcd2345", started, err)
	}
	if len(fcCPU.startedArgs) != 1 || fcCPU.startedArgs[0].Agent != agents.DefaultShell() {
		t.Fatalf("cpu-box startedArgs = %+v, want Agent=%q", fcCPU.startedArgs, agents.DefaultShell())
	}
	dialMu.Lock()
	gotDialed := slices.Clone(dialed)
	dialMu.Unlock()
	if !slices.Equal(gotDialed, []string{"gpu-box", "cpu-box"}) {
		t.Fatalf("dialed hosts = %v, want [gpu-box cpu-box]", gotDialed)
	}
	if len(fcDefault.startedArgs) != 0 {
		t.Fatalf("default-box unexpectedly started %d sessions", len(fcDefault.startedArgs))
	}

	// Explicit host="auto" is refused with auto_host_unsupported through the shared engine path.
	res, err = cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sessions_start",
		Arguments: map[string]any{"host": "auto", "confirm": true},
	})
	if err != nil {
		t.Fatalf("auto host start: %v", err)
	}
	se = decodeStructuredError(t, res)
	if se.Code != "auto_host_unsupported" || se.Kind != "usage" || se.Exit != 2 {
		t.Fatalf("auto host error = %+v, want auto_host_unsupported/usage/2", se)
	}
}
