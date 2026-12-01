package tui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestSearchMouseClickAndWheelUseSearchResults(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "alpha", SSH: "dev@alpha"},
		{Name: "beta", SSH: "dev@beta"},
	}
	be.state["alpha"] = &fakeHost{
		sessions: []client.Session{
			{ID: "a1111111", Name: "alpha-one", State: api.StateWorking, Alive: true},
			{ID: "a2222222", Name: "alpha-two", State: api.StateIdle, Alive: true},
		},
	}
	be.state["beta"] = &fakeHost{
		sessions: []client.Session{
			{ID: "b1111111", Name: "beta-target", State: api.StateIdle, Alive: true},
		},
	}

	// 1. Search from scrHosts and click row 0: must select/attach beta/b1111111, not open host alpha.
	hs := newHarness(t, be, 100, 24)
	hs.key("/")
	hs.typeText("beta-target")
	_ = hs.m.View() // populate m.geo from searchView

	clickRow0 := tea.MouseClickMsg{X: hs.m.geo.x + 2, Y: hs.m.geo.listY, Button: tea.MouseLeft}
	hs.send(clickRow0)
	if len(be.attached) != 1 || be.attached[0].Host.Name != "beta" || be.attached[0].Session != "b1111111" {
		t.Fatalf("search click from scrHosts attached %+v, want [beta/b1111111]", be.attached)
	}

	// 2. Search from scrSessions, wheel moves m.prompt.sel (not m.selIdx), and click attaches result.
	hs2 := newHarness(t, be, 100, 24)
	hs2.key("enter") // open alpha
	hs2.key("/")
	hs2.typeText("alpha-")
	_ = hs2.m.View()

	beforeSelIdx := hs2.m.selIdx
	hs2.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	if hs2.m.prompt.sel != 1 {
		t.Fatalf("wheel down in search moved prompt.sel to %d, want 1", hs2.m.prompt.sel)
	}
	if hs2.m.selIdx != beforeSelIdx {
		t.Fatalf("wheel down in search moved underlying selIdx %d -> %d", beforeSelIdx, hs2.m.selIdx)
	}

	// Clicking row 1 (already selected) attaches alpha-two (a2222222).
	clickRow1 := tea.MouseClickMsg{X: hs2.m.geo.x + 2, Y: hs2.m.geo.listY + 1, Button: tea.MouseLeft}
	hs2.send(clickRow1)
	if len(be.attached) != 2 || be.attached[1].Host.Name != "alpha" || be.attached[1].Session != "a2222222" {
		t.Fatalf("search click on row 1 attached %+v, want second attach alpha/a2222222", be.attached)
	}
}

func TestPastePreservesHostQualifierAndRejectsAmbiguousPrefix(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "alpha", SSH: "dev@alpha"},
		{Name: "beta", SSH: "dev@beta"},
	}
	be.state["alpha"] = &fakeHost{
		sessions: []client.Session{
			{ID: "abcd1111", Name: "a1", State: api.StateIdle, Alive: true},
			{ID: "abcd2222", Name: "a2", State: api.StateIdle, Alive: true},
		},
	}
	be.state["beta"] = &fakeHost{
		sessions: []client.Session{
			{ID: "abcd1111", Name: "b1", State: api.StateIdle, Alive: true},
		},
	}

	hs := newHarness(t, be, 100, 24)

	// 1. Pasting host-qualified "beta/abcd1111" must jump to beta, not alpha.
	hs.send(tea.PasteMsg{Content: "beta/abcd1111"})
	if hs.m.sel != (sessKey{"beta", "abcd1111"}) {
		t.Fatalf("paste beta/abcd1111 selected %+v, want {beta abcd1111}", hs.m.sel)
	}

	// 2. Pasting ambiguous prefix "abcd" must NOT silently jump to alpha/abcd1111; it warns.
	hs.send(tea.PasteMsg{Content: "abcd"})
	if hs.m.sel != (sessKey{"beta", "abcd1111"}) {
		t.Fatalf("ambiguous paste changed selection to %+v", hs.m.sel)
	}
	var seen string
	for _, ts := range hs.m.toasts.shown {
		seen += ts.text + "\n"
	}
	if !strings.Contains(seen, "More than one session") {
		t.Fatalf("ambiguous paste did not warn user:\n%s", seen)
	}
}

type orderedRememberBackend struct {
	*fakeBackend
	mu            sync.Mutex
	rememberDone  bool
	startedBefore bool
	setupGate     chan struct{}
	grantGate     chan struct{}
	setupEntered  chan struct{}
	grantEntered  chan struct{}
}

func (b *orderedRememberBackend) RememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error) {
	if b.setupEntered != nil {
		select {
		case b.setupEntered <- struct{}{}:
		default:
		}
	}
	if b.setupGate != nil {
		select {
		case <-b.setupGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	warn, err := b.fakeBackend.RememberSetup(ctx, host, repo, run, hash)
	b.mu.Lock()
	b.rememberDone = true
	b.mu.Unlock()
	return warn, err
}

func (b *orderedRememberBackend) RememberGrants(ctx context.Context, host, repo, hash string, answers map[string]bool) (*client.UserError, error) {
	if b.grantEntered != nil {
		select {
		case b.grantEntered <- struct{}{}:
		default:
		}
	}
	if b.grantGate != nil {
		select {
		case <-b.grantGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	warn, err := b.fakeBackend.RememberGrants(ctx, host, repo, hash, answers)
	b.mu.Lock()
	b.rememberDone = true
	b.mu.Unlock()
	return warn, err
}

type orderedRememberConn struct {
	Conn
	parent *orderedRememberBackend
}

func (c *orderedRememberConn) NewSession(ctx context.Context, a client.NewArgs) (*client.Session, error) {
	c.parent.mu.Lock()
	if !c.parent.rememberDone {
		c.parent.startedBefore = true
	}
	c.parent.mu.Unlock()
	return c.Conn.NewSession(ctx, a)
}

func (b *orderedRememberBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	c, err := b.fakeBackend.Dial(ctx, h)
	if err != nil {
		return nil, err
	}
	return &orderedRememberConn{Conn: c, parent: b}, nil
}

func TestSetupAndGrantAnswersPersistBeforeStartAgain(t *testing.T) {
	t.Run("setup answer finishes before startAgain and attach handoff", func(t *testing.T) {
		base := newFakeBackend()
		base.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
		base.state["box"] = &fakeHost{}
		be := &orderedRememberBackend{
			fakeBackend:  base,
			setupGate:    make(chan struct{}),
			setupEntered: make(chan struct{}, 1),
		}
		m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
		m.handoff = true
		m.openBg(context.Background())
		hs := newModelHarness(t, m, base)

		p := &promptState{mode: promptNew, host: "box", starting: true}
		m.prompt = p
		m.modal = &setupAsk{
			startReq: startReq{host: "box", attach: true, line: p, args: client.NewArgs{Agent: "claude", Cwd: "/work/app"}},
			q:        client.SetupQuestion{Repo: "/work/app", Script: "/work/app/.setup", Hash: "h1"},
		}

		// Press y: RememberSetup begins, NewSession MUST NOT start yet.
		_, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
		if cmd == nil {
			t.Fatal("setupAsk y returned nil cmd")
		}
		msgCh := make(chan tea.Msg, 1)
		go func() { msgCh <- cmd() }()
		<-be.setupEntered
		if m.pendingAttach != nil {
			t.Fatal("attach handoff started before RememberSetup finished")
		}
		close(be.setupGate)
		savedMsg := <-msgCh
		hs.do(func() tea.Msg { return savedMsg })

		be.mu.Lock()
		startedBefore := be.startedBefore
		done := be.rememberDone
		be.mu.Unlock()
		if !done || startedBefore {
			t.Fatalf("rememberDone=%v startedBefore=%v, want true and false", done, startedBefore)
		}
		if m.pendingAttach == nil {
			t.Fatal("expected attach handoff to queue after RememberSetup completed")
		}
	})

	t.Run("grant answer finishes before startAgain and attach handoff", func(t *testing.T) {
		base := newFakeBackend()
		base.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
		base.state["box"] = &fakeHost{}
		be := &orderedRememberBackend{
			fakeBackend:  base,
			grantGate:    make(chan struct{}),
			grantEntered: make(chan struct{}, 1),
		}
		m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
		m.handoff = true
		m.openBg(context.Background())
		hs := newModelHarness(t, m, base)

		p := &promptState{mode: promptNew, host: "box", starting: true}
		m.prompt = p
		m.modal = newGrantAsk(
			startReq{host: "box", attach: true, line: p, args: client.NewArgs{Agent: "claude", Cwd: "/work/app"}},
			client.GrantQuestion{Repo: "/work/app", File: "." + brand.Name + "/sandbox.toml", Hash: "g1", Allow: []string{"api.example.com"}},
		)

		_, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
		if cmd == nil {
			t.Fatal("grantAsk y returned nil cmd")
		}
		msgCh := make(chan tea.Msg, 1)
		go func() { msgCh <- cmd() }()
		<-be.grantEntered
		if m.pendingAttach != nil {
			t.Fatal("attach handoff started before RememberGrants finished")
		}
		close(be.grantGate)
		savedMsg := <-msgCh
		hs.do(func() tea.Msg { return savedMsg })

		be.mu.Lock()
		startedBefore := be.startedBefore
		done := be.rememberDone
		be.mu.Unlock()
		if !done || startedBefore {
			t.Fatalf("rememberDone=%v startedBefore=%v, want true and false", done, startedBefore)
		}
		if m.pendingAttach == nil {
			t.Fatal("expected attach handoff to queue after RememberGrants completed")
		}
	})
}

func TestRenameValidatesNameAndOnlineBeforeMutatingState(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	be.state["box"] = &fakeHost{
		sessions: []client.Session{{ID: "s1", Name: "original", State: api.StateIdle, Alive: true}},
	}
	hs := newHarness(t, be, 100, 24)
	hs.key("enter") // open box

	h := hs.m.hostByName("box")

	// 1. Invalid session name (looks like an ID: abcd2345) must not mutate h.sessions[0].Name or h.changes.
	beforeChanges := h.changes
	hs.key("r")
	hs.m.rename.in.set("abcd2345")
	hs.m.rename.edited = true
	hs.key("enter")
	if h.sessions[0].Name != "original" {
		t.Fatalf("invalid rename mutated session name to %q", h.sessions[0].Name)
	}
	if h.changes != beforeChanges {
		t.Fatalf("invalid rename bumped h.changes %d -> %d", beforeChanges, h.changes)
	}

	// 2. Offline host must not mutate h.sessions[0].Name or h.changes.
	h.conn = nil
	h.status = stOffline
	hs.key("r")
	hs.m.rename.in.set("valid-new-name")
	hs.m.rename.edited = true
	hs.key("enter")
	if h.sessions[0].Name != "original" {
		t.Fatalf("offline rename mutated session name to %q", h.sessions[0].Name)
	}
	if h.changes != beforeChanges {
		t.Fatalf("offline rename bumped h.changes %d -> %d", beforeChanges, h.changes)
	}
}
