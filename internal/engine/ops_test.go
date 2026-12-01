package engine_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

type fakeOpsConn struct {
	sessions   []client.Session
	listErr    error
	peekData   []byte
	peekCols   int
	peekRows   int
	peekErr    error
	features   map[string]bool
	sentID     string
	sentText   string
	sentEnter  bool
	sendErr    error
	stopRes    *client.StopResult
	stopErr    error
	policySnap *api.PolicySnapshot
	policyErr  error
	closed     bool
}

func (f *fakeOpsConn) NewSession(_ context.Context, _ client.NewArgs) (*client.Session, error) {
	return nil, errors.New("unexpected NewSession")
}

func (f *fakeOpsConn) Close() { f.closed = true }

func (f *fakeOpsConn) HasFeature(name string) bool {
	if f.features == nil {
		return true
	}
	return f.features[name]
}

func (f *fakeOpsConn) Sessions(_ context.Context) ([]client.Session, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.sessions, nil
}

func (f *fakeOpsConn) Peek(_ context.Context, _ string, _ int) ([]byte, int, int, error) {
	if f.peekErr != nil {
		return nil, 0, 0, f.peekErr
	}
	return f.peekData, f.peekCols, f.peekRows, nil
}

func (f *fakeOpsConn) SendText(_ context.Context, id, text string, enter bool) error {
	f.sentID = id
	f.sentText = text
	f.sentEnter = enter
	return f.sendErr
}

func (f *fakeOpsConn) Stop(_ context.Context, id string) (*client.StopResult, error) {
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	if f.stopRes != nil {
		return f.stopRes, nil
	}
	return &client.StopResult{
		Session: client.Session{ID: id, Name: "app", State: api.StateStopped, Alive: false},
	}, nil
}

func (f *fakeOpsConn) PolicyList(_ context.Context, _ string) (api.PolicySnapshot, error) {
	if f.policyErr != nil {
		return api.PolicySnapshot{}, f.policyErr
	}
	if f.policySnap != nil {
		return *f.policySnap, nil
	}
	return api.PolicySnapshot{}, errors.New("no policy")
}

func newTestStoreWithHosts(t *testing.T, hosts ...client.Host) *client.Store {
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

func TestEngineListHostsAndSessionsWithoutWake(t *testing.T) {
	t.Parallel()
	store := newTestStoreWithHosts(t,
		client.Host{Name: "alpha", SSH: "alpha"},
		client.Host{Name: "beta", SSH: "beta"},
	)

	var wakeMu sync.Mutex
	var wakeSeen []bool
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(ctx context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			wakeMu.Lock()
			wakeSeen = append(wakeSeen, client.WakeAllowed(ctx))
			wakeMu.Unlock()
			if h.Name == "beta" {
				return nil, &client.UserError{Msg: "beta is unreachable", Code: "ssh_failed"}
			}
			return &fakeOpsConn{
				sessions: []client.Session{{ID: "abcd2345", Name: "app", Agent: "claude", Alive: true, State: api.StateIdle}},
			}, nil
		},
	})

	hosts, err := eng.ListHosts(context.Background())
	if err != nil || len(hosts) != 2 {
		t.Fatalf("ListHosts = (%d, %v), want 2 hosts", len(hosts), err)
	}
	if got := engine.MapHostList(hosts); len(got.Hosts) != 2 || got.V != schema.Version {
		t.Fatalf("MapHostList = %+v", got)
	}

	listed, err := eng.ListSessions(context.Background(), engine.ListSessionsRequest{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(listed.Hosts) != 2 {
		t.Fatalf("listed hosts = %d, want 2", len(listed.Hosts))
	}
	if listed.Hosts[0].Host != "alpha" || len(listed.Hosts[0].Sessions) != 1 || listed.Hosts[0].Error != "" {
		t.Errorf("alpha = %+v", listed.Hosts[0])
	}
	if listed.Hosts[1].Host != "beta" || !strings.Contains(listed.Hosts[1].Error, "unreachable") {
		t.Errorf("beta = %+v", listed.Hosts[1])
	}
	for _, woke := range wakeSeen {
		if woke {
			t.Errorf("ListSessions dialled without WithoutWake")
		}
	}

	// Filtering to an unknown host returns typed not_found.
	if _, err := eng.ListSessions(context.Background(), engine.ListSessionsRequest{Host: "ghost"}); err == nil {
		t.Fatal("expected error for unknown host")
	} else {
		var ee *engine.Error
		if !errors.As(err, &ee) || ee.Kind != client.KindNotFound {
			t.Errorf("unknown host err = %#v, want KindNotFound", err)
		}
	}
}

func TestEngineShowPeekSendStopSession(t *testing.T) {
	t.Parallel()
	store := newTestStoreWithHosts(t, client.Host{Name: "alpha", SSH: "alpha"})
	lanFalse := false
	conn := &fakeOpsConn{
		sessions: []client.Session{{
			ID:    "abcd2345",
			Name:  "app",
			Agent: "claude",
			Alive: true,
			State: api.StateIdle,
			Cols:  100,
			Rows:  30,
			Wall:  &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
		}},
		peekData: []byte("\x1b[32mhello\x1b[0m\r\nworld\r\n"),
		peekCols: 100,
		peekRows: 30,
		policySnap: &api.PolicySnapshot{
			Revision: 2,
			Preset:   "open",
			Unknown:  "allow",
			LAN:      &lanFalse,
		},
	}

	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return conn, nil
		},
	})

	// Show by bare unique name includes mapped policy snapshot.
	shown, err := eng.ShowSession(context.Background(), engine.ShowSessionRequest{Session: "app"})
	if err != nil {
		t.Fatalf("ShowSession: %v", err)
	}
	shownSchema := shown.ToSchema()
	if shownSchema.Address != "alpha/abcd2345" || shownSchema.Policy == nil || shownSchema.Policy.Revision != 2 {
		t.Errorf("ShowSession schema = %+v", shownSchema)
	}

	// Peek renders plain text and marks output untrusted.
	peeked, err := eng.PeekSession(context.Background(), engine.PeekSessionRequest{Session: "alpha/app"})
	if err != nil {
		t.Fatalf("PeekSession: %v", err)
	}
	peekSchema := peeked.ToSchema()
	if !peekSchema.Untrusted || len(peekSchema.Lines) != 30 || peekSchema.Lines[0] != "hello" || peekSchema.Lines[1] != "world" {
		t.Errorf("PeekSession schema = %+v", peekSchema)
	}

	// Negative max_bytes is rejected with bad_value.
	if _, err := eng.PeekSession(context.Background(), engine.PeekSessionRequest{Session: "alpha/app", MaxBytes: -5}); err == nil {
		t.Error("expected error for negative max_bytes")
	}

	// Send without wait sends text with Enter unless no_enter is set.
	if _, err := eng.SendSession(context.Background(), engine.SendSessionRequest{
		Session: "alpha/app",
		Text:    "run tests",
		NoEnter: true,
	}); err != nil {
		t.Fatalf("SendSession: %v", err)
	}
	if conn.sentID != "abcd2345" || conn.sentText != "run tests" || conn.sentEnter {
		t.Errorf("sent = (%q, %q, enter=%v)", conn.sentID, conn.sentText, conn.sentEnter)
	}

	// Timeout without wait is rejected.
	if _, err := eng.SendSession(context.Background(), engine.SendSessionRequest{
		Session:    "alpha/app",
		Text:       "hi",
		Timeout:    time.Minute,
		TimeoutSet: true,
	}); err == nil {
		t.Error("expected error for timeout without wait")
	}

	// Stop delegates to Stop and returns stopped session schema.
	stopped, err := eng.StopSession(context.Background(), engine.StopSessionRequest{Session: "alpha/abcd2345"})
	if err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if stopped.ToSchema().State != api.StateStopped {
		t.Errorf("StopSession state = %q, want stopped", stopped.ToSchema().State)
	}
}

func TestEngineWatchEventsSnapshotAndFollow(t *testing.T) {
	t.Parallel()
	store := newTestStoreWithHosts(t,
		client.Host{Name: "alpha", SSH: "alpha"},
		client.Host{Name: "beta", SSH: "beta"},
	)
	t1 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Second)

	eng := engine.New(engine.Deps{
		Store: store,
		WatchHostEvents: func(ctx context.Context, h client.Host, req api.EventsWatchArgs, onEvent func(api.WatchEvent) error) error {
			if client.WakeAllowed(ctx) {
				t.Errorf("WatchHostEvents for %s did not set WithoutWake", h.Name)
			}
			if !req.Follow {
				if h.Name == "alpha" {
					return onEvent(api.WatchEvent{Event: api.EventTurnDone, Host: "alpha", Session: "s1", Time: t2})
				}
				return onEvent(api.WatchEvent{Event: api.EventNeedsInput, Host: "beta", Session: "s2", Time: t1})
			}
			if h.Name == "alpha" {
				if err := onEvent(api.WatchEvent{Event: api.EventStateChanged, Host: "alpha", Session: "s1", State: api.StateIdle, Time: t2}); err != nil {
					return err
				}
			}
			<-ctx.Done()
			return ctx.Err()
		},
	})

	// Snapshot collects from both hosts sorted chronologically without waking stopped hosts.
	snapTarget, err := eng.ResolveWatchTarget(context.Background(), engine.WatchEventsRequest{})
	if err != nil {
		t.Fatalf("ResolveWatchTarget snapshot: %v", err)
	}
	events, err := eng.WatchEventsResolved(context.Background(), snapTarget, nil)
	if err != nil {
		t.Fatalf("WatchEventsResolved snapshot: %v", err)
	}
	if len(events) != 2 || events[0].Host != "beta" || events[1].Host != "alpha" {
		t.Fatalf("snapshot events = %+v, want [beta, alpha]", events)
	}

	// Follow streams until context cancel without waking stopped hosts.
	ctx, cancel := context.WithCancel(context.Background())
	followTarget, err := eng.ResolveWatchTarget(ctx, engine.WatchEventsRequest{Host: "alpha", Follow: true})
	if err != nil {
		t.Fatalf("ResolveWatchTarget follow: %v", err)
	}
	var got []api.WatchEvent
	_, err = eng.WatchEventsResolved(ctx, followTarget, func(ev api.WatchEvent) error {
		got = append(got, ev)
		cancel()
		return nil
	})
	if err != nil {
		t.Fatalf("WatchEventsResolved follow: %v", err)
	}
	if len(got) != 1 || got[0].Event != api.EventStateChanged {
		t.Fatalf("follow events = %+v", got)
	}
}
