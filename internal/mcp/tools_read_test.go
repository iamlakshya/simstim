package mcp_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
)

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

func TestReadToolsDelegateNegativeBoundsToEngine(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	eng := engine.New(engine.Deps{Store: store})
	srv := internalmcp.New(eng, "0.2.0-test")
	cs := connectInMemory(t, srv, nil)
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
	}{
		{
			name: "sessions_peek negative max_bytes",
			tool: "sessions_peek",
			args: map[string]any{"session": "box/abcd2345", "max_bytes": -1},
		},
		{
			name: "events_list negative limit",
			tool: "events_list",
			args: map[string]any{"host": "box", "limit": -1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s): %v", tc.tool, err)
			}
			se := decodeStructuredError(t, res)
			if se.Code != "bad_value" || se.Kind != "usage" || se.Exit != 2 {
				t.Fatalf("%s error = %+v, want bad_value/usage/2", tc.name, se)
			}
		})
	}
}
