package engine_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestCheckConfigHooksValidAndInvalid(t *testing.T) {
	t.Run("valid hooks pass", func(t *testing.T) {
		store := newTestStore(t, `
[[hooks]]
events = ["detach", "exited", "failed", "pull", "start", "stop", "rm"]
run = "cat > /dev/null"
timeout = "15s"

[[hooks]]
run = "true"
`)
		eng := engine.New(engine.Deps{Store: store})
		rep := eng.CheckConfig(context.Background(), engine.CheckConfigRequest{})
		if !rep.OK || len(rep.Findings) != 0 {
			t.Fatalf("CheckConfig valid hooks failed: OK=%v findings=%+v", rep.OK, rep.Findings)
		}
	})

	t.Run("missing run, unknown event, bad timeout and unknown key report locations", func(t *testing.T) {
		store := newTestStore(t, `
[[hooks]]
events = ["detatch"]
run = ""
timeout = "90s"

[[hooks]]
cmd = "echo wrong"
run = "echo ok"
`)
		eng := engine.New(engine.Deps{Store: store})
		rep := eng.CheckConfig(context.Background(), engine.CheckConfigRequest{})
		if rep.OK {
			t.Fatalf("expected CheckConfig to fail for invalid hooks")
		}
		var sawMissingRun, sawBadEvent, sawBadTimeout, sawUnknownKey bool
		for _, f := range rep.Findings {
			switch {
			case strings.Contains(f.Message, "hooks[0] needs run"):
				sawMissingRun = true
				if f.Line != 4 {
					t.Errorf("missing run line = %d, want 4", f.Line)
				}
			case strings.Contains(f.Message, `unknown event "detatch"`):
				sawBadEvent = true
				if f.Line != 3 {
					t.Errorf("bad event line = %d, want 3", f.Line)
				}
				if !slices.Contains(f.Suggestions, "detach") {
					t.Errorf("bad event suggestions = %v, want detach", f.Suggestions)
				}
			case strings.Contains(f.Message, "hooks[0] timeout:"):
				sawBadTimeout = true
				if f.Line != 5 {
					t.Errorf("bad timeout line = %d, want 5", f.Line)
				}
			case f.Code == "unknown_key" && strings.Contains(f.Message, "cmd"):
				sawUnknownKey = true
			}
		}
		if !sawMissingRun || !sawBadEvent || !sawBadTimeout || !sawUnknownKey {
			t.Fatalf("missing expected findings (run=%v event=%v timeout=%v unknown=%v): %+v",
				sawMissingRun, sawBadEvent, sawBadTimeout, sawUnknownKey, rep.Findings)
		}
	})
}

func TestEngineEmitsStartLaptopEvent(t *testing.T) {
	store := newTestStore(t, `
[[hooks]]
events = ["start"]
run = "true"
`)
	fixedNow := time.Date(2026, 4, 12, 12, 0, 0, 0, time.UTC)
	var events []schema.AlertEvent
	conn := &fakeSessionConn{}
	eng := engine.New(engine.Deps{
		Store: store,
		Clock: func() time.Time { return fixedNow },
		OnLaptopEvent: func(_ context.Context, _ client.Settings, ev schema.AlertEvent) {
			events = append(events, ev)
		},
	})
	host := client.Host{Name: "box", SSH: "box", WallFloor: api.LevelNone}
	_, err := eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host: host,
		Conn: conn,
		BaseArgs: &client.NewArgs{
			Agent:     "shell",
			Name:      "work",
			Cwd:       "/srv/repo",
			Wall:      api.LevelNone,
			Downgrade: true,
		},
		WallResolved:     true,
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
	}, nil)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d laptop events, want 1", len(events))
	}
	if events[0].Event != client.LaptopHookStart || events[0].Host != "box" || events[0].Session.Name != "work" {
		t.Fatalf("unexpected start event: %+v", events[0])
	}
	if !events[0].Time.Equal(fixedNow) {
		t.Fatalf("event time = %v, want %v", events[0].Time, fixedNow)
	}

	// OpenShellSession emits start only when a new shell session is created.
	existingShell := client.Session{ID: "sh1", Name: "shell", Agent: "shell", SandboxOf: "parent1", Alive: true}
	conn.sessions = []client.Session{existingShell}
	target := client.Session{ID: "parent1", Name: "parent", Wall: &api.WallInfo{Level: api.LevelProcess}, Alive: true}
	if _, err := eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
		Host:         host,
		Conn:         conn,
		Target:       target,
		SkipRemember: true,
	}, nil); err != nil {
		t.Fatalf("OpenShellSession reuse: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("reusing shell emitted laptop event unexpectedly: %+v", events)
	}
	if _, err := eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
		Host:         host,
		Conn:         conn,
		Target:       target,
		New:          true,
		Name:         "extra-shell",
		SkipRemember: true,
	}, nil); err != nil {
		t.Fatalf("OpenShellSession new: %v", err)
	}
	if len(events) != 2 || events[1].Session.Name != "extra-shell" {
		t.Fatalf("new shell did not emit start event: %+v", events)
	}
}
