package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestNewSessionFormHostRowSupportsAuto(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	be := labBackend()
	for i := range be.hosts {
		if be.hosts[i].Name == "atlas-dev" || be.hosts[i].Name == "gcp-dev" {
			be.hosts[i].WallFloor = api.LevelMicroVM
		}
	}
	be.state["atlas-dev"].info.MemoryMax = 8 << 30
	be.state["atlas-dev"].latency = 5 * time.Millisecond
	be.state["gcp-dev"].info.MemoryMax = 32 << 30
	be.state["gcp-dev"].latency = 5 * time.Millisecond

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	hs.key("n")
	hs.key("ctrl+f")

	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("expected *newSession modal, got %T", hs.m.modal)
	}
	if len(d.hostChoices) < 2 || d.hostChoices[0] != client.HostAuto {
		t.Fatalf("hostChoices = %v, want auto first", d.hostChoices)
	}
	if d.host != "atlas-dev" {
		t.Fatalf("initial host = %q, want atlas-dev", d.host)
	}

	// Tab to Host row (0 agent -> 1 folder -> 2 name -> 3 worktree -> 5 wall -> 6 host).
	for d.field != 6 {
		hs.key("tab")
	}
	hs.key("left")
	if d.host != client.HostAuto {
		t.Fatalf("after left on Host row: host = %q, want auto", d.host)
	}
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "New session (auto)") {
		t.Fatalf("expected auto title in screen:\n%s", screen)
	}

	// Submit detached (ctrl+enter) -> picks gcp-dev (32 GiB > 8 GiB) and records placed_by="auto".
	hs.key("ctrl+enter")
	gcp := hs.m.hostByName("gcp-dev")
	if gcp == nil {
		t.Fatal("missing gcp-dev host")
	}
	found := false
	for _, s := range gcp.sessions {
		if s.PlacedBy == client.HostAuto && s.PlaceReason != "" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected auto-placed session on gcp-dev, got sessions=%+v", gcp.sessions)
	}
}

func TestOpenNewSessionWithDefaultAuto(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv(client.DefaultHostEnv(), "")
	be := labBackend()

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	hs.m.defaultHost = client.HostAuto
	hs.m.openHost(nil) // all sessions view
	hs.m.sel = sessKey{}
	for _, hc := range hs.m.hosts {
		hc.sessions = nil
	}
	hs.key("n")

	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("expected *newSession modal when default=auto, got %T", hs.m.modal)
	}
	if d.host != client.HostAuto {
		t.Fatalf("dialog host = %q, want auto", d.host)
	}
}

type settingsOverrideBackend struct {
	*fakeBackend
	settings client.Settings
}

func (b *settingsOverrideBackend) Settings() client.Settings { return b.settings }

func openAutoDialog(hs *harness) *newSession {
	hs.m.motion = false
	hs.key("n")
	hs.key("ctrl+f")
	d, ok := hs.m.modal.(*newSession)
	if !ok {
		hs.t.Fatalf("expected *newSession modal, got %T", hs.m.modal)
	}
	for d.field != 6 {
		hs.key("tab")
	}
	for d.host != client.HostAuto {
		hs.key("left")
	}
	return d
}

func TestLauncherAutoSecretsFallbackWallAndReservationCancel(t *testing.T) {
	t.Run("untrusted host is excluded when secrets are configured", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		base := labBackend()
		for i := range base.hosts {
			switch base.hosts[i].Name {
			case "atlas-dev":
				base.hosts[i].WallFloor = api.LevelMicroVM
				base.hosts[i].Trusted = true
			case "gcp-dev":
				base.hosts[i].WallFloor = api.LevelMicroVM
				base.hosts[i].Trusted = false
			}
		}
		base.state["atlas-dev"].info.MemoryMax = 8 << 30
		base.state["atlas-dev"].latency = 5 * time.Millisecond
		base.state["gcp-dev"].info.MemoryMax = 64 << 30 // more room, but untrusted
		base.state["gcp-dev"].latency = 5 * time.Millisecond

		s := client.DefaultSettings()
		s.UI.Motion = "off"
		s.Attach.DetachKey = "ctrl+\\"
		s.Secrets = map[string]any{"ANTHROPIC_API_KEY": "echo sk-test"}
		s.Sandbox.Secrets = []string{"ANTHROPIC_API_KEY"}
		be := &settingsOverrideBackend{fakeBackend: base, settings: s}

		hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
		m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
		m.after = func(d time.Duration, msg tea.Msg) tea.Cmd { return func() tea.Msg { return timerMsg{d, msg} } }
		m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd { return func() tea.Msg { return fn(c.Run()) } }
		hs.m = m
		t.Cleanup(m.Close)
		hs.send(tea.WindowSizeMsg{Width: 80, Height: 24})
		hs.do(m.Init())

		openAutoDialog(hs)
		hs.key("ctrl+enter")

		atlas := hs.m.hostByName("atlas-dev")
		gcp := hs.m.hostByName("gcp-dev")
		placedAtlas := false
		for _, sess := range atlas.sessions {
			if sess.PlacedBy == client.HostAuto {
				placedAtlas = true
			}
		}
		if !placedAtlas {
			t.Fatalf("expected trusted atlas-dev to be chosen when secrets configured; atlas=%+v gcp=%+v modal=%T", atlas.sessions, gcp.sessions, hs.m.modal)
		}
		for _, sess := range gcp.sessions {
			if sess.PlacedBy == client.HostAuto {
				t.Fatalf("untrusted gcp-dev should not be chosen when secrets are configured")
			}
		}
	})

	t.Run("unpinned host without FeatureFacts does not fabricate microvm", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		be := labBackend()
		for i := range be.hosts {
			be.hosts[i].WallFloor = ""
			be.state[be.hosts[i].Name].info.Walls = nil
		}
		hs := newHarness(t, be, 80, 24)
		d := openAutoDialog(hs)
		hs.key("ctrl+enter")

		if d.starting {
			t.Fatalf("expected start to finish with error on unpinned hosts without facts")
		}
		if d.err == nil {
			t.Fatalf("unpinned host without FeatureFacts falsely qualified as microvm and succeeded")
		}
	})

	t.Run("Host auto with Wall gvisor on microvm floor starts without downgrade prompt", func(t *testing.T) {
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		be := labBackend()
		for i := range be.hosts {
			if be.hosts[i].Name == "atlas-dev" || be.hosts[i].Name == "gcp-dev" {
				be.hosts[i].WallFloor = api.LevelMicroVM
			}
		}
		be.state["atlas-dev"].info.MemoryMax = 8 << 30
		be.state["atlas-dev"].latency = 5 * time.Millisecond
		be.state["gcp-dev"].info.MemoryMax = 32 << 30
		be.state["gcp-dev"].latency = 5 * time.Millisecond

		hs := newHarness(t, be, 80, 24)
		d := openAutoDialog(hs)
		// Move to Wall field (field 5) and pick gvisor.
		for d.field != 5 {
			hs.key("tab")
		}
		for formWallChoices[d.wi] != api.LevelGVisor {
			hs.key("right")
		}
		hs.key("ctrl+enter")

		if _, isDown := hs.m.modal.(*downgradeAsk); isDown {
			t.Fatalf("Host: auto + Wall: gvisor on microvm floor unexpectedly opened downgradeAsk")
		}
		gcp := hs.m.hostByName("gcp-dev")
		found := false
		for _, sess := range gcp.sessions {
			if sess.PlacedBy == client.HostAuto {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected auto session on gcp-dev with Wall=gvisor on microvm floor; modal=%T", hs.m.modal)
		}
	})

	t.Run("reservation is cancelled on start failure and retried on no_room", func(t *testing.T) {
		// Non-retryable start error cancels the placements.json reservation.
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		be := labBackend()
		for i := range be.hosts {
			if be.hosts[i].Name == "atlas-dev" || be.hosts[i].Name == "gcp-dev" {
				be.hosts[i].WallFloor = api.LevelMicroVM
			}
		}
		be.state["atlas-dev"].info.MemoryMax = 8 << 30
		be.state["atlas-dev"].latency = 5 * time.Millisecond
		be.state["gcp-dev"].info.MemoryMax = 32 << 30
		be.state["gcp-dev"].latency = 5 * time.Millisecond
		be.state["gcp-dev"].newErr = &client.UserError{Msg: "disk broken", Hint: "check host", Code: "start_failed"}

		hs := newHarness(t, be, 80, 24)
		d := openAutoDialog(hs)
		hs.key("ctrl+enter")

		if d.err == nil {
			t.Fatalf("expected start error on gcp-dev")
		}
		entries, err := client.LoadPlacements(context.Background())
		if err != nil {
			t.Fatalf("LoadPlacements: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("leaked reservations in placements.json after start error: %+v", entries)
		}

		// Retryable no_room cancels gcp-dev reservation and lands on atlas-dev.
		be.state["gcp-dev"].newErr = &client.UserError{Msg: "no room on gcp-dev", Hint: "try another host", Code: api.CodeNoRoom}
		hs.key("ctrl+enter")

		atlas := hs.m.hostByName("atlas-dev")
		foundAtlas := false
		for _, sess := range atlas.sessions {
			if sess.PlacedBy == client.HostAuto {
				foundAtlas = true
			}
		}
		if !foundAtlas {
			t.Fatalf("expected no_room retry to succeed on atlas-dev; err=%v modal=%T", d.err, hs.m.modal)
		}
		entries, err = client.LoadPlacements(context.Background())
		if err != nil {
			t.Fatalf("LoadPlacements after retry: %v", err)
		}
		if len(entries) != 1 || entries[0].Host != "atlas-dev" {
			t.Fatalf("placements after no_room retry = %+v, want only atlas-dev", entries)
		}
	})
}

type slowFactsConn struct {
	*fakeConn
	delay time.Duration
}

func (c *slowFactsConn) HasFeature(f string) bool { return f == api.FeatureFacts }

func (c *slowFactsConn) Facts(ctx context.Context) (api.HostFacts, error) {
	t := time.NewTimer(c.delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return api.HostFacts{}, ctx.Err()
	case <-t.C:
	}
	return api.HostFacts{
		At:             time.Now().UTC(),
		OS:             "linux",
		Arch:           "amd64",
		Level:          api.LevelGVisor,
		CPUs:           4,
		MemTotal:       16 << 30,
		MemForSessions: 12 << 30,
		Room:           10 << 30,
		DiskFree:       40 << 30,
	}, nil
}

func TestAutoLauncherNeedHonoursSessionsMemoryMaxAndErrors(t *testing.T) {
	s := client.DefaultSettings()
	s.Sessions.MemoryMax = "16G"
	req, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: s,
		WallFlag: api.LevelGVisor,
		Agent:    "claude",
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest: %v", err)
	}
	if req.Need.Memory != 16<<30 {
		t.Fatalf("need.Memory = %d, want %d from sessions.memory_max", req.Need.Memory, int64(16<<30))
	}

	// Explicit sandbox.memory = "auto" skips sessions.memory_max.
	s.Sandbox.Memory = "auto"
	reqAuto, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: s,
		WallFlag: api.LevelGVisor,
		Agent:    "claude",
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest(auto): %v", err)
	}
	if reqAuto.Need.Memory == 16<<30 {
		t.Fatalf("explicit sandbox.memory=auto should skip sessions.memory_max, got %d", reqAuto.Need.Memory)
	}

	// Invalid sandbox.memory returns an error instead of being dropped.
	s.Sandbox.Memory = "not-a-size"
	if _, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: s,
		WallFlag: api.LevelGVisor,
		Agent:    "claude",
	}); err == nil {
		t.Fatal("expected error for invalid sandbox.memory")
	}

	// Invalid SSH key layer returns an error instead of being dropped.
	bad := client.DefaultSettings()
	bad.Sandbox.SSHKeys = []string{"bad key name!"}
	if _, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: bad,
		WallFlag: api.LevelGVisor,
		Agent:    "claude",
	}); err == nil {
		t.Fatal("expected error for invalid sandbox.ssh_keys")
	}
}

func TestAutoPlacementFetchesHostFactsConcurrently(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	be := newFakeBackend()
	for _, name := range []string{"h1", "h2", "h3"} {
		be.hosts = append(be.hosts, client.Host{Name: name, SSH: name, WallFloor: api.LevelGVisor})
		be.state[name] = &fakeHost{info: client.HostInfo{OS: "linux", Arch: "amd64", MemoryMax: 16 << 30}}
	}
	m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
	t.Cleanup(m.Close)
	for _, hc := range m.hosts {
		hc.status = stOnline
		hc.conn = &slowFactsConn{fakeConn: &fakeConn{be: be, name: hc.name(), done: make(chan struct{})}, delay: 70 * time.Millisecond}
	}

	start := time.Now()
	cmd := m.startAutoSession(startReq{args: client.NewArgs{Agent: "claude", Wall: api.LevelGVisor}})
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			if sub != nil {
				_ = sub()
			}
		}
	}
	elapsed := time.Since(start)
	if elapsed >= 180*time.Millisecond {
		t.Fatalf("startAutoSession took %v for 3x70ms hosts; expected concurrent execution (<180ms)", elapsed)
	}
}

func TestHostNameIndexTracksMutationsAndCandidateLookups(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	be := newFakeBackend()
	var cands []client.Host
	var names []any
	for i := range 32 {
		name := fmt.Sprintf("pool-%02d", i)
		h := client.Host{Name: name, SSH: name, Trusted: true}
		be.hosts = append(be.hosts, h)
		be.state[name] = &fakeHost{info: client.HostInfo{OS: "linux", Arch: "amd64"}}
		cands = append(cands, h)
		names = append(names, name)
	}
	m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
	t.Cleanup(m.Close)
	m.screen, m.cur = scrSessions, ""
	m.sel = sessKey{}
	m.repoOrigin = "github.com/acme/api"
	m.settings.Repos = map[string]client.PolicyLayer{
		"github.com/acme/*": {Sandbox: client.PolicySandbox{Host: names}},
	}
	for _, hc := range m.hosts {
		hc.status = stOffline
	}
	if !m.hostIndexFresh() || len(m.hostIndex.byName) != 32 {
		t.Fatalf("hostIndex not synced after New: fresh=%v len=%d", m.hostIndexFresh(), len(m.hostIndex.byName))
	}
	if got := newSessionReason(m); !strings.HasSuffix(got, "is offline") {
		t.Fatalf("newSessionReason with all offline candidates = %q, want offline reason", got)
	}

	// Marking the last candidate online clears the reason and reflects in snapshotCandidateConns.
	last := m.hostByName("pool-31")
	if last == nil {
		t.Fatal("hostByName(pool-31) = nil")
	}
	last.status = stOnline
	last.conn = &fakeConn{be: be, name: "pool-31", done: make(chan struct{})}
	if got := newSessionReason(m); got != "" {
		t.Fatalf("newSessionReason with online fallback candidate = %q, want empty", got)
	}
	snaps := m.snapshotCandidateConns(engine.CandidateRuleMeta{
		Candidates: append(append([]client.Host(nil), cands...), client.Host{Name: "missing"}),
	})
	if len(snaps) != 33 || !snaps["pool-31"].online || snaps["pool-00"].online || snaps["missing"].err == nil {
		t.Fatalf("unexpected candidate snapshots: len=%d pool-31=%+v pool-00=%+v missing=%+v", len(snaps), snaps["pool-31"], snaps["pool-00"], snaps["missing"])
	}

	// addHost, rememberCreatedHost and removeHost keep the index in sync.
	_ = m.addHost(client.Host{Name: "added", SSH: "added"}, nil, nil)
	m.rememberCreatedHost(client.Host{Name: "created", SSH: "created"})
	if !m.hostIndexFresh() || m.hostByName("added") == nil || m.hostByName("created") == nil {
		t.Fatalf("hostIndex missed added/created hosts: fresh=%v", m.hostIndexFresh())
	}
	_ = m.removeHost("added")
	if !m.hostIndexFresh() || m.hostByName("added") != nil {
		t.Fatalf("hostIndex retained removed host: fresh=%v", m.hostIndexFresh())
	}
}
