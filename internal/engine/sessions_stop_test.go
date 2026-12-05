package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/mutagen"
	"github.com/iamlakshya/simstim/internal/schema"
)

type recordingStopper struct {
	gotArgs     client.StopArgs
	gotDeadline time.Time
	hasDeadline bool
	result      client.StopResult
}

func (r *recordingStopper) Stop(ctx context.Context, id string) (*client.StopResult, error) {
	return r.StopWith(ctx, client.StopArgs{ID: id})
}

func (r *recordingStopper) StopWith(ctx context.Context, args client.StopArgs) (*client.StopResult, error) {
	r.gotArgs = args
	r.gotDeadline, r.hasDeadline = ctx.Deadline()
	cp := r.result
	return &cp, nil
}

func TestEngineStopSessionKeepMemoryDeadlineAndLaptopEvents(t *testing.T) {
	cfgDir := t.TempDir()
	hookCfg := "[[hooks]]\non = [\"stop\"]\ncommand = \"true\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(hookCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{
		ConfigDir: cfgDir,
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
	})
	var events []schema.AlertEvent
	eng := engine.New(engine.Deps{
		Store: st,
		OnLaptopEvent: func(_ context.Context, _ client.Settings, ev schema.AlertEvent) {
			events = append(events, ev)
		},
	})
	h := client.Host{Name: "alpha", SSH: "alpha"}
	primary := client.Session{ID: "abcd2345", Name: "web", State: api.StateStopped}
	child := client.Session{ID: "efgh6789", Name: "shell", State: api.StateStopped}

	// 1. Plain stop gets a ~60s deadline.
	plainStopper := &recordingStopper{
		result: client.StopResult{Session: primary},
	}
	beforePlain := time.Now()
	_, err := eng.StopSession(context.Background(), engine.StopSessionRequest{
		Host:   &h,
		Conn:   plainStopper,
		Target: &primary,
	})
	if err != nil {
		t.Fatalf("StopSession plain: %v", err)
	}
	if !plainStopper.hasDeadline {
		t.Fatal("StopSession plain did not set a deadline")
	}
	plainBudget := plainStopper.gotDeadline.Sub(beforePlain)
	if plainBudget < 50*time.Second || plainBudget > 70*time.Second {
		t.Fatalf("StopSession plain deadline budget = %v, want ~60s", plainBudget)
	}

	// 2. KeepMemory stop gets a ~120s deadline and emits LaptopHookStop for all sessions.
	events = nil
	kmStopper := &recordingStopper{
		result: client.StopResult{
			Session:    primary,
			Sessions:   []client.Session{primary, child},
			MemoryKept: true,
		},
	}
	beforeKM := time.Now()
	_, err = eng.StopSession(context.Background(), engine.StopSessionRequest{
		Host:       &h,
		Conn:       kmStopper,
		Target:     &primary,
		KeepMemory: true,
	})
	if err != nil {
		t.Fatalf("StopSession --keep-memory: %v", err)
	}
	if !kmStopper.gotArgs.KeepMemory {
		t.Fatal("StopSession did not forward KeepMemory=true")
	}
	kmBudget := kmStopper.gotDeadline.Sub(beforeKM)
	if kmBudget < 105*time.Second || kmBudget > 130*time.Second {
		t.Fatalf("StopSession --keep-memory deadline budget = %v, want ~120s", kmBudget)
	}
	if len(events) != 2 {
		t.Fatalf("StopSession emitted %d laptop events, want 2: %+v", len(events), events)
	}
	for i, ev := range events {
		if ev.Event != client.LaptopHookStop || ev.Reason != "memory kept" {
			t.Errorf("event[%d] = %+v, want event=%q reason=%q", i, ev, client.LaptopHookStop, "memory kept")
		}
	}

	// 3. Address-based StopSession (stdioapi/mcp path) also emits LaptopHookStop.
	store2 := newTestStoreWithHosts(t, client.Host{Name: "alpha", SSH: "alpha"})
	if err := os.WriteFile(store2.SettingsPath(), []byte(hookCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	events = nil
	addrConn := &fakeOpsConn{
		sessions: []client.Session{{ID: "abcd2345", Name: "web", State: api.StateWorking}},
	}
	eng2 := engine.New(engine.Deps{
		Store: store2,
		Dial: func(context.Context, client.Host, bool) (engine.SessionConn, error) {
			return addrConn, nil
		},
		OnLaptopEvent: func(_ context.Context, _ client.Settings, ev schema.AlertEvent) {
			events = append(events, ev)
		},
	})
	if _, err := eng2.StopSession(context.Background(), engine.StopSessionRequest{Session: "alpha/abcd2345"}); err != nil {
		t.Fatalf("address StopSession: %v", err)
	}
	if len(events) != 1 || events[0].Event != client.LaptopHookStop || events[0].Session.ID != "abcd2345" {
		t.Fatalf("address StopSession laptop events = %+v, want 1 stop event for abcd2345", events)
	}

	// 4. Sync cleanup failure during StopSession must surface cleanup_failed
	// instead of silently succeeding while leaving warnings populated.
	mutagenDir := mutagen.DataDir(st.StateDir())
	if err := os.MkdirAll(mutagenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutagen.SessionsPath(mutagenDir), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	events = nil
	stopRes, err := eng.StopSession(context.Background(), engine.StopSessionRequest{
		Host:   &h,
		Conn:   plainStopper,
		Target: &primary,
	})
	var ee *engine.Error
	if !errors.As(err, &ee) || ee.Code != "cleanup_failed" || ee.Kind != client.KindFailed {
		t.Fatalf("StopSession with corrupt mutagen state err = %v, want cleanup_failed/KindFailed", err)
	}
	if len(stopRes.Warnings) == 0 {
		t.Fatalf("StopSession cleanup failure warnings = %v, want non-empty", stopRes.Warnings)
	}
	if len(events) != 1 || events[0].Event != client.LaptopHookStop {
		t.Fatalf("StopSession cleanup failure laptop events = %+v, want 1 stop event", events)
	}
}
