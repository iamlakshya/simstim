package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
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

type emptyMachineTestProvider struct {
	name      string
	tr        *clienttest.Transport
	destroyed int
	mu        sync.Mutex
}

func (p *emptyMachineTestProvider) Name() string { return p.name }
func (p *emptyMachineTestProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, nil
}
func (p *emptyMachineTestProvider) Open(client.Host) (client.Lifecycle, error) {
	return &emptyMachineTestLifecycle{p: p}, nil
}

type emptyMachineTestLifecycle struct{ p *emptyMachineTestProvider }

func (*emptyMachineTestLifecycle) Status(context.Context) (string, error) {
	return client.MachineRunning, nil
}
func (*emptyMachineTestLifecycle) Start(context.Context) error { return nil }
func (*emptyMachineTestLifecycle) Stop(context.Context) error  { return nil }
func (l *emptyMachineTestLifecycle) Destroy(context.Context) error {
	l.p.mu.Lock()
	l.p.destroyed++
	l.p.mu.Unlock()
	return nil
}
func (l *emptyMachineTestLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return l.p.tr, nil
}

func TestDestroyEmptySessionMachineGuardsRemainingAndConcurrentSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tr := &clienttest.Transport{
		Features: []string{api.FeatureDrain},
		Sessions: []client.Session{{ID: "live2345", Name: "other", State: api.StateWorking, Alive: true}},
	}
	var drains []api.DrainArgs
	tr.OnDrain = func(a api.DrainArgs) {
		drains = append(drains, a)
	}
	prov := &emptyMachineTestProvider{name: "fakeempty", tr: tr}
	eng, st := newIsolatedEngine(t, prov)
	h := client.Host{
		Name:    "m-work",
		Machine: &client.Machine{Provider: "fakeempty", ID: "id-1", Session: "work", SessionID: "abcd2342"},
	}
	if err := st.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}

	// 1. Remaining live session keeps the machine and restores drain=off.
	destroyed, err := eng.DestroyEmptySessionMachine(ctx, h)
	if err != nil || destroyed {
		t.Fatalf("DestroyEmptySessionMachine(remaining) = (%v, %v), want (false, nil)", destroyed, err)
	}
	if prov.destroyed != 0 {
		t.Fatalf("destroyed = %d, want 0", prov.destroyed)
	}
	if len(drains) != 2 || !drains[0].On || drains[0].Reason != "prune" || drains[1].On {
		t.Fatalf("drain calls = %+v, want [on(prune), off]", drains)
	}
	if _, err := st.FindHost(h.Name); err != nil {
		t.Fatalf("host forgotten despite remaining session: %v", err)
	}

	// 2. Existing user drain mark is preserved (not cleared) when sessions remain.
	drains = nil
	tr.Answers = map[string]any{
		api.OpDoctor: api.HostInfo{Drain: &api.DrainResult{Draining: true, Reason: "maintenance"}},
	}
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	if err != nil || destroyed {
		t.Fatalf("DestroyEmptySessionMachine(already draining) = (%v, %v), want (false, nil)", destroyed, err)
	}
	if len(drains) != 0 {
		t.Fatalf("already-draining host unexpectedly modified drain: %+v", drains)
	}
	tr.Answers = nil

	// 3. Listing error and missing FeatureDrain both fail closed and keep the machine.
	drains = nil
	tr.Features = nil
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	var ee *Error
	if destroyed || !errors.As(err, &ee) || ee.Code != "sessions_working" {
		t.Fatalf("DestroyEmptySessionMachine(missing FeatureDrain) = (%v, %v), want (false, sessions_working)", destroyed, err)
	}
	tr.Features = []string{api.FeatureDrain}

	tr.Fail(api.OpLs, &proto.Error{Code: "read_failed", Message: "disk error"})
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	if destroyed || !errors.As(err, &ee) || ee.Code != "sessions_working" {
		t.Fatalf("DestroyEmptySessionMachine(ls error) = (%v, %v), want (false, sessions_working)", destroyed, err)
	}
	if len(drains) != 2 || !drains[0].On || drains[1].On {
		t.Fatalf("drain calls on ls error = %+v, want [on(prune), off]", drains)
	}
	tr.Fail(api.OpLs, nil)

	// 4. Shared host lock held by concurrent session creation blocks teardown with host_busy.
	tr.Sessions = nil
	unlockShared, err := st.LockHostShared(ctx, h.Name)
	if err != nil {
		t.Fatal(err)
	}
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	unlockShared()
	if destroyed || !errors.As(err, &ee) || ee.Code != "host_busy" {
		t.Fatalf("DestroyEmptySessionMachine(shared lock held) = (%v, %v), want (false, host_busy)", destroyed, err)
	}
	if prov.destroyed != 0 {
		t.Fatalf("destroyed while shared lock held = %d, want 0", prov.destroyed)
	}

	// 5. Concurrent remote session created right before drain takes effect is caught by Sessions.
	drains = nil
	tr.OnDrain = func(a api.DrainArgs) {
		drains = append(drains, a)
		if a.On {
			tr.Sessions = []client.Session{{ID: "race2345", Name: "raced", State: api.StateStarting, Alive: true}}
		}
	}
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	if err != nil || destroyed {
		t.Fatalf("DestroyEmptySessionMachine(concurrent remote start) = (%v, %v), want (false, nil)", destroyed, err)
	}
	if prov.destroyed != 0 || len(drains) != 2 || !drains[0].On || drains[1].On {
		t.Fatalf("concurrent remote start: destroyed=%d drains=%+v", prov.destroyed, drains)
	}

	// 6. When zero sessions remain, drains, destroys machine and forgets host.
	drains = nil
	tr.Sessions = nil
	tr.OnDrain = func(a api.DrainArgs) {
		drains = append(drains, a)
	}
	destroyed, err = eng.DestroyEmptySessionMachine(ctx, h)
	if err != nil || !destroyed {
		t.Fatalf("DestroyEmptySessionMachine(empty) = (%v, %v), want (true, nil)", destroyed, err)
	}
	if prov.destroyed != 1 || len(drains) != 1 || !drains[0].On {
		t.Fatalf("empty destroy: destroyed=%d drains=%+v", prov.destroyed, drains)
	}
	if _, err := st.FindHost(h.Name); !isHostNotFoundErr(err) {
		t.Fatalf("host still saved after empty destroy: %v", err)
	}
}
