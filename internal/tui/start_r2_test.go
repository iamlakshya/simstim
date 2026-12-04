package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type factsCapConn struct {
	*fakeConn
}

func (*factsCapConn) HasFeature(f string) bool { return f == api.FeatureFacts }

func runCmdMsgs(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, sub := range batch {
			out = append(out, runCmdMsgs(sub)...)
		}
		return out
	}
	if msg == nil {
		return nil
	}
	return []tea.Msg{msg}
}

func TestRealBackendStartSessionFailsClosedOnBrokenConfig(t *testing.T) {
	root := t.TempDir()
	st := client.NewStore(client.Roots{
		HomeDir:   root,
		ConfigDir: filepath.Join(root, "cfg"),
		StateDir:  filepath.Join(root, "state"),
		CacheDir:  filepath.Join(root, "cache"),
	})
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", SSH: "box", Trusted: true}
	if err := st.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	// Start with valid config so the launcher boots with cached settings.
	if err := os.WriteFile(st.SettingsPath(), []byte("[ui]\nmotion = \"off\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Deps{Store: st})
	be := realBackend{engine: eng}
	m := New(context.Background(), be, Options{Engine: eng, Now: func() time.Time { return time.Unix(1700000000, 0) }})
	defer m.Close()

	fb := newFakeBackend()
	fb.hosts = []client.Host{h}
	fb.state["box"] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
	fc := &fakeConn{be: fb, name: "box"}
	hc := m.hostByName("box")
	hc.conn, hc.status = fc, stOnline

	// Break config.toml after startup; realBackend start must fail closed and never
	// substitute cached m.settings or launch a session.
	if err := os.WriteFile(st.SettingsPath(), []byte("[[broken toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	msgs := runCmdMsgs(m.startSession(hc, startReq{args: client.NewArgs{Agent: "shell", Cwd: "~"}}))
	var got *startedMsg
	for _, msg := range msgs {
		if sm, ok := msg.(startedMsg); ok {
			got = &sm
		}
	}
	if got == nil || got.err == nil {
		t.Fatalf("expected strict config error from realBackend startSession, got %+v", got)
	}
	if len(fb.callList()) != 0 {
		t.Fatalf("broken config still launched session on host: calls=%v", fb.callList())
	}

	// Automatic placement on realBackend must also fail closed on broken config.toml.
	autoMsgs := runCmdMsgs(m.startAutoSession(startReq{args: client.NewArgs{Agent: "shell", Cwd: "~"}}))
	var autoGot *startedMsg
	for _, msg := range autoMsgs {
		if sm, ok := msg.(startedMsg); ok {
			autoGot = &sm
		}
	}
	if autoGot == nil || autoGot.err == nil {
		t.Fatalf("expected strict config error from realBackend startAutoSession, got %+v", autoGot)
	}
}

func TestAutoSessionUsesBuildPlaceRequestAndPreservesAutoCandidate(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "needs-rt", SSH: "needs-rt", Trusted: true},
	}
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	be.customSettings = &s
	const gib = int64(1 << 30)
	be.state["needs-rt"] = &fakeHost{
		info: client.HostInfo{Arch: "amd64", Agents: map[string]string{"shell": "/bin/sh"}},
		facts: api.HostFacts{
			Arch:     "amd64",
			Level:    api.LevelGVisor,
			Room:     16 * gib,
			DiskFree: 20 * gib,
			Health: []api.Health{{
				ID:       "runtime-missing",
				Severity: "blocks_new",
				Level:    api.LevelMicroVM,
				Text:     "missing vmm",
			}},
		},
	}

	hs := newHarness(t, be, 120, 36)
	hc := hs.m.hostByName("needs-rt")
	if fc, ok := unclean(hc.conn).(*fakeConn); ok {
		hc.conn = &factsCapConn{fakeConn: fc}
	}
	r := startReq{
		args: client.NewArgs{
			Agent: "shell",
			Cwd:   "~",
			Wall:  api.LevelMicroVM,
			Image: "ghcr.io/acme/custom:v1",
		},
	}
	msgs := runCmdMsgs(hs.m.startAutoSession(r))
	var placed *autoPlacedMsg
	for _, msg := range msgs {
		if am, ok := msg.(autoPlacedMsg); ok {
			placed = &am
		}
	}
	if placed == nil || placed.err != nil {
		t.Fatalf("autoPlacedMsg = %+v", placed)
	}
	if placed.req.autoCandidate == nil || !placed.req.autoCandidate.NeedsRuntime {
		t.Fatalf("expected AutoCandidate with NeedsRuntime=true, got %+v", placed.req.autoCandidate)
	}
	if placed.req.autoBaseNeed == nil || placed.req.autoBaseNeed.Image != "ghcr.io/acme/custom:v1" {
		t.Fatalf("expected BuildPlaceRequest image override in autoBaseNeed, got %+v", placed.req.autoBaseNeed)
	}

	// Retry clears autoCandidate and autoBaseNeed before re-placing.
	retry, _ := hs.m.handleAutoStartError(startedMsg{
		startReq: placed.req,
		err:      &client.UserError{Msg: "no room", Code: api.CodeNoRoom},
	}, true)
	if !retry {
		t.Fatalf("expected retry on retryable CodeNoRoom error")
	}
}

func TestHostRuleMultiCandidateFailoverInLauncher(t *testing.T) {
	setup := func(t *testing.T, mac1Offline bool) (*harness, *fakeBackend) {
		t.Helper()
		be := newFakeBackend()
		be.hosts = []client.Host{
			{Name: "mac1", SSH: "mac1", Trusted: true},
			{Name: "mac2", SSH: "mac2", Trusted: true},
		}
		s := client.DefaultSettings()
		s.UI.Motion = "off"
		s.Repos = map[string]client.PolicyLayer{
			"github.com/acme/*": {
				Sandbox: client.PolicySandbox{Host: []any{"mac1", "mac2"}},
			},
		}
		be.customSettings = &s
		mac1 := &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
		if mac1Offline {
			mac1.dialErr = &client.UserError{Msg: "mac1 is away", Code: "offline"}
		} else {
			mac1.newErr = &client.UserError{Msg: "mac1 has no room", Code: api.CodeNoRoom}
		}
		be.state["mac1"] = mac1
		be.state["mac2"] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
		hs := newHarness(t, be, 120, 40)
		hs.m.screen, hs.m.cur = scrSessions, ""
		hs.m.repoOrigin = "github.com/acme/api"
		return hs, be
	}

	for _, tc := range []struct {
		name        string
		mac1Offline bool
	}{
		{"failover_on_no_room", false},
		{"failover_on_offline_first_candidate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hs, _ := setup(t, tc.mac1Offline)
			if reason := newSessionReason(hs.m); reason != "" {
				t.Fatalf("newSessionReason = %q, want empty when second candidate is online", reason)
			}
			hs.m.openNewSession()
			d, ok := hs.m.modal.(*newSession)
			if !ok {
				t.Fatalf("modal = %T, want *newSession", hs.m.modal)
			}
			if d.host != "mac1" || len(d.hostRuleMeta.Candidates) != 2 {
				t.Fatalf("pre-filled host=%q candidates=%d, want mac1 / 2", d.host, len(d.hostRuleMeta.Candidates))
			}

			// Submit without attaching (ctrl+enter) and run the resulting commands.
			hs.key("ctrl+enter")
			mac2 := hs.m.hostByName("mac2")
			if len(mac2.sessions) != 1 {
				t.Fatalf("expected failover session on mac2, got mac2 sessions=%+v modalErr=%v", mac2.sessions, d.err)
			}
			if mac2.sessions[0].PlacedBy != "rule" {
				t.Fatalf("session PlacedBy = %q, want rule", mac2.sessions[0].PlacedBy)
			}
		})
	}

	// Manually changing the host clears rule candidates so failover does not run.
	hs, _ := setup(t, false)
	hs.m.openNewSession()
	d := hs.m.modal.(*newSession)
	d.field = 6
	d.hostKey(hs.m, "right")
	if len(d.hostRuleMeta.Candidates) != 0 {
		t.Fatalf("manual host switch kept candidates: %+v", d.hostRuleMeta.Candidates)
	}
}

func TestOnShellOpenedSurfacesHookWarningsOnEveryPath(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "box", Trusted: true}}
	be.state["box"] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
	hs := newHarness(t, be, 120, 36)
	hc := hs.m.hostByName("box")
	fail := []client.HookFailure{{Command: "shell-hook", Err: errors.New("boom")}}

	cases := []struct {
		name string
		msg  shellOpenedMsg
	}{
		{"error", shellOpenedMsg{h: hc, hostName: "box", conn: hc.conn, err: &client.UserError{Msg: "open failed"}, hookFails: fail}},
		{"nil_session", shellOpenedMsg{h: hc, hostName: "box", conn: hc.conn, hookFails: fail}},
		{"host_changed", shellOpenedMsg{h: hc, hostName: "box", conn: nil, s: &client.Session{ID: "abcd2345", Name: "sh"}, hookFails: fail}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs.m.toasts.shown = nil
			_ = hs.m.onShellOpened(tc.msg)
			foundHook := false
			for _, ts := range hs.m.toasts.shown {
				if strings.Contains(ts.text, "shell-hook") || strings.Contains(ts.hint, "shell-hook") || strings.Contains(ts.text, "hook") {
					foundHook = true
				}
			}
			if !foundHook {
				t.Fatalf("case %s dropped hook warning; toasts=%+v", tc.name, hs.m.toasts.shown)
			}
		})
	}
}
