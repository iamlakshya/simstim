package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

type stubSessionDeleter struct {
	res    client.DeleteResult
	err    error
	closed bool
}

func (s *stubSessionDeleter) DeleteNamed(context.Context, string, string) (client.DeleteResult, error) {
	return s.res, s.err
}

func (s *stubSessionDeleter) Close() { s.closed = true }

func TestDestroySessionMachineGuardsHostIdentityAndLock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	prov := &failingDestroyProvider{name: "fake"}
	eng, st := newIsolatedEngine(t, prov)

	oldHost := client.Host{
		Name:    "sess-box",
		Machine: &client.Machine{Provider: "fake", ID: "old-id", Session: "app", SessionID: "ab123456"},
	}
	newHost := client.Host{
		Name:    "sess-box",
		Machine: &client.Machine{Provider: "fake", ID: "new-id", Session: "app2", SessionID: "cd123456"},
	}
	if err := st.SaveHost(ctx, newHost); err != nil {
		t.Fatal(err)
	}

	// Destroying with stale host snapshot must refuse with host_changed without touching replacement.
	err := eng.DestroySessionMachine(ctx, oldHost)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "host_changed" {
		t.Fatalf("DestroySessionMachine(stale) err = %v, want host_changed", err)
	}
	if prov.destroyed != 0 {
		t.Fatalf("stale DestroySessionMachine destroyed %d machines, want 0", prov.destroyed)
	}
	got, err := st.FindHost("sess-box")
	if err != nil || got.Machine == nil || got.Machine.ID != "new-id" {
		t.Fatalf("replacement host lost: (%+v, %v)", got, err)
	}

	// Contended per-host lock must refuse with host_busy.
	unlock, err := st.LockHost(ctx, "sess-box", "host rm")
	if err != nil {
		t.Fatal(err)
	}
	err = eng.DestroySessionMachine(ctx, newHost)
	unlock()
	if !errors.As(err, &ee) || ee.Code != "host_busy" {
		t.Fatalf("contended DestroySessionMachine err = %v, want host_busy", err)
	}

	// Matching host snapshot destroys machine and forgets host cleanly.
	if err := eng.DestroySessionMachine(ctx, newHost); err != nil {
		t.Fatalf("DestroySessionMachine(matching): %v", err)
	}
	if prov.destroyed != 1 {
		t.Fatalf("destroyed = %d, want 1", prov.destroyed)
	}
	if _, err := st.FindHost("sess-box"); !isHostNotFoundErr(err) {
		t.Fatalf("host still saved after DestroySessionMachine: %v", err)
	}
}

func TestDeleteSessionReportsCleanupErrorsAndEmitsRmHookOnMachineDestroyFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Folder-session cleanup error is surfaced in both result and error.
	eng, st := newIsolatedEngine(t)
	blocker := filepath.Join(st.StateDir(), "folder-sessions.json")
	if err := os.MkdirAll(filepath.Join(blocker, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := eng.DeleteSession(ctx, DeleteSessionRequest{
		Host:    client.Host{Name: "box"},
		Conn:    &stubSessionDeleter{res: client.DeleteResult{}},
		Session: client.Session{ID: "ab123456", Name: "app"},
	})
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "cleanup_failed" {
		t.Fatalf("DeleteSession cleanup failure err = %v, want cleanup_failed", err)
	}
	if len(res.CleanupWarnings) == 0 || res.CleanupErr == nil {
		t.Fatalf("DeleteSession result missing cleanup diagnostics: %+v", res)
	}

	// 2. LaptopHookRm still fires when DestroySessionMachine fails after DeleteNamed succeeded.
	failProv := &failingDestroyProvider{name: "fake", destroyErr: errors.New("provider timeout")}
	eng2, st2 := newIsolatedEngine(t, failProv)
	h := client.Host{
		Name:    "ephem",
		Machine: &client.Machine{Provider: "fake", ID: "id-1", Session: "app", SessionID: "ef123456"},
	}
	if err := st2.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	settings := client.Settings{
		Hooks: []client.HookConfig{{
			Events: []string{client.LaptopHookRm},
			Run:    "true",
		}},
	}
	var gotEvents []schema.AlertEvent
	hookCtx := WithLaptopEventSink(ctx, func(_ context.Context, _ client.Settings, ev schema.AlertEvent) {
		gotEvents = append(gotEvents, ev)
	})
	conn := &stubSessionDeleter{res: client.DeleteResult{}}
	_, err = eng2.DeleteSession(hookCtx, DeleteSessionRequest{
		Host:     h,
		Conn:     conn,
		Session:  client.Session{ID: "ef123456", Name: "app"},
		Settings: &settings,
	})
	if err == nil {
		t.Fatal("expected DestroySessionMachine failure to be returned")
	}
	if !conn.closed {
		t.Fatal("expected connection closed before DestroySessionMachine")
	}
	if len(gotEvents) != 1 || gotEvents[0].Event != client.LaptopHookRm || gotEvents[0].Session.ID != "ef123456" {
		t.Fatalf("expected LaptopHookRm event despite machine destroy failure, got %+v", gotEvents)
	}
}
