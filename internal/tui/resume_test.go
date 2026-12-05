package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// resumeCalls are the resumes that the launcher asked the hosts for.
func resumeCalls(be *fakeBackend) []string {
	return slices.DeleteFunc(be.callList(), func(c string) bool { return !strings.HasPrefix(c, "resume ") })
}

// After the memory cap stopped an agent, the resume comes first, in the
// line under the list and in the keys. u resumes it in the same session,
// and the launcher then attaches to it, as after a start.
func TestResumeAfterTheCap(t *testing.T) {
	hs := endedLab(t, 80, 24)
	out := plainScreen(hs.m)
	for _, want := range []string{
		"✕ stopped at its memory cap of 1.5 GiB   u resume",
		"u resume   d delete   enter peek   esc hosts   ctrl+o commands",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q on the screen:\n%s", want, out)
		}
	}
	hs.key("u")
	if calls := resumeCalls(hs.be); len(calls) != 1 || calls[0] != "resume gcp-dev g3 memory=0 secrets=map[]" {
		t.Fatalf("resume calls = %q", calls)
	}
	if len(hs.be.attached) != 1 || hs.be.attached[0].Session != "g3" {
		t.Fatalf("after the resume, attached to %+v", hs.be.attached)
	}
	if s := hs.m.selected(); s == nil || s.ID != "g3" || ended(*s) {
		t.Errorf("the importer's row after the resume: %+v", s)
	}
}

// The key needs an agent that has ended. The palette offers the resume
// with its key, and says why it cannot run.
func TestResumeNeedsAnEndedAgent(t *testing.T) {
	hs := sessions(t, 80, 24)
	if s := hs.m.selected(); s == nil || ended(*s) {
		t.Fatalf("selected %+v, want a live session", s)
	}
	hs.key("u")
	hasToast(t, hs.m, "Not available: the agent still runs.")
	if calls := resumeCalls(hs.be); len(calls) != 0 {
		t.Fatalf("resumed a live agent: %q", calls)
	}
	for _, c := range hs.m.cmds() {
		if c.name() != "session: resume" {
			continue
		}
		if c.keyLabel() != "u" || c.label() != "Resume session" || c.reason(hs.m) != "the agent still runs" {
			t.Errorf("the palette's resume: key %q, label %q, reason %q", c.keyLabel(), c.label(), c.reason(hs.m))
		}
		hs.key("end")
		if r := c.reason(hs.m); r != "" {
			t.Errorf("the palette cannot resume an agent that exited: %q", r)
		}
		return
	}
	t.Fatal("no resume in the palette")
}

// After a clean exit, as when the user quits the agent, a delete is more
// likely, so it comes first. A lost agent comes back with u too, and the
// restore of every lost session follows. Without a holder, Enter names the
// keys.
func TestResumeStepsFollowHowTheAgentEnded(t *testing.T) {
	hs := sessions(t, 120, 36)
	hs.key("end")
	if out := plainScreen(hs.m); !strings.Contains(out, "✓ exited with code 0   d delete   u resume") {
		t.Errorf("after a clean exit:\n%s", out)
	}
	hs.key("enter")
	if ts := hs.m.toasts.shown; len(ts) == 0 || ts[len(ts)-1].hint != "Press u to resume it, or d to delete it." {
		t.Errorf("Enter without a holder: %+v", ts)
	}

	hs = endedLab(t, 120, 36)
	hs.key("down", "down")
	restore := restoreCommand(hs.m.hostByName("gcp-dev"))
	if out := plainScreen(hs.m); !strings.Contains(out, "◌ the host restarted   u resume   → "+restore+"   d delete") {
		t.Errorf("a lost agent:\n%s", out)
	}
	hs.key("u")
	if calls := resumeCalls(hs.be); len(calls) != 1 || !strings.HasPrefix(calls[0], "resume gcp-dev g5 ") {
		t.Errorf("resume calls = %q", calls)
	}
}

// A resume fetches the secrets the session started with that hosts.toml
// gives the host, and no others. The host names the secrets, so a secret
// that hosts.toml does not give it needs the command line, where the user
// names it too: the launcher fetches nothing, and says so. A failed resume
// says why, with the step to try.
func TestResumeSecretsAndErrors(t *testing.T) {
	hs := endedLab(t, 80, 24)
	h := hs.m.hostByName("gcp-dev")
	setSecrets := func(names ...string) {
		for i := range h.sessions {
			if h.sessions[i].ID == "g3" {
				h.sessions[i].Secrets = names
			}
		}
	}
	h.host.Trusted = true
	h.host.Secrets = []string{"TOKEN"}
	hs.be.secrets = map[string]api.Secret{"TOKEN": "t0k", "OTHER": "x", "GITHUB_TOKEN": "gh"}
	setSecrets("TOKEN", "GITHUB_TOKEN")
	hs.key("u")
	if calls := hs.be.callList(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "resume ") || strings.HasPrefix(c, "secrets ") }) {
		t.Fatalf("a host that asked for a secret it is not given got a resume: %q", calls)
	}
	hasToast(t, hs.m, "Importer on gcp-dev asks for secrets that hosts.toml does not give gcp-dev: GITHUB_TOKEN.")
	if ts := hs.m.toasts.shown; !strings.Contains(ts[len(ts)-1].hint, "resume gcp-dev/g3 --secret GITHUB_TOKEN") {
		t.Errorf("the step to pass it: %q", ts[len(ts)-1].hint)
	}

	setSecrets("TOKEN")
	hs.be.state["gcp-dev"].resumeErr = &client.UserError{Msg: "the helper on gcp-dev is too old to resume a session", Hint: "update it"}
	hs.key("u")
	if calls := resumeCalls(hs.be); len(calls) != 1 || calls[0] != "resume gcp-dev g3 memory=0 secrets=map[TOKEN:[redacted]]" {
		t.Fatalf("resume calls = %q", calls)
	}
	hasToast(t, hs.m, "The helper on gcp-dev is too old to resume a session.")
	if len(hs.be.attached) != 0 {
		t.Fatal("attached after a failed resume")
	}
}

// While a resume of the session runs, u does nothing more, and after the
// memory cap, the notice says which cap the agent gets again.
func TestResumeOnceAtATime(t *testing.T) {
	hs := endedLab(t, 80, 24)
	cmd := hs.m.resumeSelected()
	if cmd == nil || !hs.m.resuming[sessKey{"gcp-dev", "g3"}] {
		t.Fatal("u did not start a resume")
	}
	hasToast(t, hs.m, "Resuming importer on gcp-dev, with its cap of 1.5 GiB…")
	if again := hs.m.resumeSelected(); again != nil {
		t.Error("a second u started another resume of the same session")
	}
	hs.do(cmd)
	if hs.m.resuming[sessKey{"gcp-dev", "g3"}] || len(resumeCalls(hs.be)) != 1 {
		t.Errorf("after the resume: running %v, calls %q", hs.m.resuming, resumeCalls(hs.be))
	}
}

// When the selection has moved on by the time the agent runs again, the
// launcher does not attach, and says that it runs.
func TestResumedElsewhere(t *testing.T) {
	hs := endedLab(t, 80, 24)
	res := &client.ResumeResult{Session: client.Session{ID: "g4", Name: "fuzz", State: api.StateWorking, Alive: true}}
	hs.m.attach = &client.AttachState{Key: "gcp-dev/g4", Offset: 4096, Valid: true}
	hs.do(hs.m.onResumed(resumedMsg{key: sessKey{"gcp-dev", "g4"}, res: res}))
	if len(hs.be.attached) != 0 {
		t.Fatal("attached to a session that is no longer selected")
	}
	hasToast(t, hs.m, "Resumed fuzz on gcp-dev.")
	if hs.m.attach.Valid {
		t.Error("the old holder's offset would be replayed from the new one")
	}
}

func TestResumedMemoryFallbackShowsWarningToast(t *testing.T) {
	hs := endedLab(t, 80, 24)
	res := &client.ResumeResult{
		Session:        client.Session{ID: "g4", Name: "fuzz", State: api.StateWorking, Alive: true},
		MemoryFallback: "snapshot state corrupt",
	}
	hs.do(hs.m.onResumed(resumedMsg{key: sessKey{"gcp-dev", "g4"}, res: res}))
	hasToast(t, hs.m, "Memory could not be restored; fuzz started fresh: snapshot state corrupt")
}

type mirrorResumeConn struct {
	Conn
	gotArgs client.ResumeArgs
	called  bool
}

func (c *mirrorResumeConn) HasFeature(name string) bool { return name == api.FeatureMirror }

func (c *mirrorResumeConn) Resume(ctx context.Context, a client.ResumeArgs) (*client.ResumeResult, error) {
	c.called = true
	c.gotArgs = a
	return c.Conn.Resume(ctx, a)
}

func TestResumeOffUpdateLoopUsesStoreAndPopulatesMirrorRefresh(t *testing.T) {
	// 1. Corrupt config in injected Store must not fail synchronously in Update;
	// it runs inside the background cmd using m.eng.Store().
	badDir := t.TempDir()
	badStore := client.NewStore(client.Roots{ConfigDir: badDir})
	if err := os.WriteFile(badStore.SettingsPath(), []byte("[[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hs := endedLab(t, 80, 24)
	hs.m.eng = engine.New(engine.Deps{Store: badStore})
	cmd := hs.m.resumeSelected()
	if cmd == nil || !hs.m.resuming[sessKey{"gcp-dev", "g3"}] {
		t.Fatal("resumeSelected did not defer work off Update")
	}
	hs.do(cmd)
	if hs.m.resuming[sessKey{"gcp-dev", "g3"}] {
		t.Fatal("resuming flag not cleared after async error")
	}
	if calls := resumeCalls(hs.be); len(calls) != 0 {
		t.Fatalf("Resume called despite corrupt Store config: %v", calls)
	}

	// 2. Walled mirrored session populates RefreshMirror and HomeFiles from Store.HomeDir.
	homeDir := t.TempDir()
	claudeDir := filepath.Join(homeDir, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	goodStore := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(homeDir, ".config"),
		HomeDir:   homeDir,
	})
	hs2 := endedLab(t, 80, 24)
	hs2.m.eng = engine.New(engine.Deps{Store: goodStore})
	h := hs2.m.hostByName("gcp-dev")
	mc := &mirrorResumeConn{Conn: unclean(h.conn)}
	h.conn = cleanConn{mc}
	for i := range h.sessions {
		if h.sessions[i].ID == "g3" {
			h.sessions[i].Agent = "claude"
			h.sessions[i].Wall = &api.WallInfo{Level: api.LevelProcess, GuestHome: "/home/agent"}
		}
	}
	hs2.key("u")
	if !mc.called || !mc.gotArgs.RefreshMirror {
		t.Fatalf("mirrored resume did not set RefreshMirror: called=%v args=%+v", mc.called, mc.gotArgs)
	}
	foundSettings := false
	for _, f := range mc.gotArgs.HomeFiles {
		if f.RelPath == ".claude/settings.json" {
			foundSettings = true
		}
	}
	if !foundSettings {
		t.Fatalf("mirrored resume missing .claude/settings.json from Store.HomeDir: %+v", mc.gotArgs.HomeFiles)
	}
}

func TestOnStoppedSyncsSelectionWhenHideExited(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.m.hideExited = true
	hs.m.syncSel()
	h, s := hs.m.selectedPair()
	if h == nil || s == nil {
		t.Fatal("expected a selected session")
	}
	stoppedID := s.ID
	stoppedRow := *s
	stoppedRow.State = api.StateStopped
	stoppedRow.Alive = false

	_ = hs.m.onStopped(stoppedMsg{
		host: h.name(),
		id:   stoppedID,
		name: s.Name,
		res:  &client.StopResult{Session: stoppedRow},
	})
	if hs.m.sel.id == stoppedID {
		t.Fatalf("onStopped left selection on hidden stopped session %q instead of syncing selection", stoppedID)
	}
}

func TestResumeHandlesAgentRunningRace(t *testing.T) {
	hs := endedLab(t, 80, 24)
	st := hs.be.state["gcp-dev"]
	st.resumeErr = &client.UserError{Msg: "agent already runs", Code: "agent_running"}
	for i := range st.sessions {
		if st.sessions[i].ID == "g3" {
			st.sessions[i].State = api.StateWorking
			st.sessions[i].Alive = true
			st.sessions[i].ExitCode = nil
		}
	}
	hs.key("u")
	if len(hs.be.attached) != 1 || hs.be.attached[0].Session != "g3" {
		t.Fatalf("after agent_running race, attached = %+v, want g3", hs.be.attached)
	}
	if s := hs.m.selected(); s == nil || s.ID != "g3" || ended(*s) {
		t.Fatalf("selected row after agent_running race = %+v, want running g3", s)
	}
}

func TestStopSelectedUsesEngineStopSessionForSyncAndHooks(t *testing.T) {
	stateDir := testhome.TempDir(t, "stop")
	st := client.NewStore(client.Roots{
		ConfigDir: t.TempDir(),
		StateDir:  stateDir,
		CacheDir:  t.TempDir(),
	})
	fb := newFakeBackend()
	fb.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	fb.state["box"] = &fakeHost{
		sessions: []client.Session{{
			ID:    "abcd2345",
			Name:  "web",
			Agent: "claude",
			Cwd:   "/repo",
			State: api.StateWorking,
			Alive: true,
		}},
	}
	hb := &hookTestBackend{
		fakeBackend: fb,
		settings: client.Settings{
			Hooks: []client.HookConfig{{Run: "echo stop"}},
		},
	}

	// Corrupt the mutagen sync state under Store.StateDir so Engine.StopSession's
	// managed sync cleanup surfaces cleanup_failed if and only if stopSelected
	// routes through Engine.StopSession.
	mutDir := filepath.Join(stateDir, "mutagen")
	if err := os.MkdirAll(mutDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mutDir, "sessions.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Deps{Store: st})
	m := New(context.Background(), hb, Options{Engine: eng})
	t.Cleanup(m.Close)
	m.settings = hb.settings
	hc := m.hostByName("box")
	hc.status = stOnline
	hc.conn = &fakeConn{be: fb, name: "box", done: make(chan struct{})}
	hc.sessions = append([]client.Session(nil), fb.state["box"].sessions...)
	m.screen, m.cur = scrSessions, "box"
	m.syncSel()

	cmd := m.stopSelected()
	if cmd == nil {
		t.Fatal("stopSelected returned nil cmd")
	}
	msg, ok := cmd().(stoppedMsg)
	if !ok {
		t.Fatalf("stopSelected msg = %T, want stoppedMsg", msg)
	}
	if msg.err == nil || !strings.Contains(msg.err.Error(), "local cleanup failed") {
		t.Fatalf("stopSelected err = %v, want cleanup_failed from Engine.StopSession sync cleanup", msg.err)
	}
	if msg.res == nil || msg.res.Session.State != api.StateStopped {
		t.Fatalf("stopSelected res = %+v, want stopped session preserved despite sync cleanup error", msg.res)
	}
	hb.mu.Lock()
	events := append([]string(nil), func() []string {
		out := make([]string, len(hb.events))
		for i, ev := range hb.events {
			out[i] = ev.Event
		}
		return out
	}()...)
	hb.mu.Unlock()
	if len(events) != 1 || events[0] != client.LaptopHookStop {
		t.Fatalf("laptop hook events = %v, want [%s]", events, client.LaptopHookStop)
	}
	_ = m.onStopped(msg)
	if hc.sessions[0].State != api.StateStopped {
		t.Fatalf("onStopped did not update row state to stopped: %+v", hc.sessions[0])
	}
}
