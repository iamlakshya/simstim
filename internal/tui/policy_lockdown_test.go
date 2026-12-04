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

func newModelHarness(t *testing.T, m *Model, be *fakeBackend) *harness {
	t.Helper()
	if be == nil {
		be = newFakeBackend()
	}
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd {
		return func() tea.Msg { return fn(c.Run()) }
	}
	hs := &harness{t: t, m: m, be: be, clock: now, results: make(chan tea.Msg, 4096)}
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 100, Height: 24})
	hs.do(m.Init())
	return hs
}

func TestDemoLockdownAndPolicyRuleNeverWriteDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))

	be := newDemoBackend(false)
	m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
	t.Cleanup(m.Close)

	cmd := m.triggerLockdown()
	if cmd == nil {
		t.Fatal("triggerLockdown returned nil cmd")
	}
	msg := cmd()
	_, _ = m.Update(msg)

	if _, err := os.Stat(client.LaptopLockdownPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("demo lockdown wrote real lockdown.json: err=%v", err)
	}
	if _, err := os.Stat(client.PolicyPendingPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("demo lockdown wrote real policy-pending.json: err=%v", err)
	}

	if saved, err := savePolicyLayerRule(context.Background(), be, m.eng, "repo", "github.com/acme/app", "allow", "api.example.com"); err != nil || !saved {
		t.Fatalf("demo savePolicyLayerRule: saved=%v err=%v", saved, err)
	}
	cfgPath := filepath.Join(client.ConfigDir(), "config.toml")
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("demo savePolicyLayerRule wrote real config.toml: err=%v", err)
	}
}

func TestLockdownReportsPersistErrorHonestly(t *testing.T) {
	dir := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(dir, "config"),
		StateDir:  filepath.Join(dir, "state"),
		CacheDir:  filepath.Join(dir, "cache"),
	})
	// Block writing policy-pending.json by creating a directory at that path.
	if err := os.MkdirAll(st.PolicyPendingPath(), 0o700); err != nil {
		t.Fatalf("mkdir pending path: %v", err)
	}

	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "offline-box", SSH: "dev@offline-box"}}
	be.state["offline-box"] = &fakeHost{dialErr: errors.New("connection refused")}

	m := New(context.Background(), be, Options{
		Now:    func() time.Time { return now },
		Engine: engine.New(engine.Deps{Store: st}),
	})
	hs := newModelHarness(t, m, be)

	hs.do(m.triggerLockdown())

	var seen string
	for _, ts := range m.toasts.shown {
		seen += ts.text + "\n"
	}
	if strings.Contains(seen, "will apply at next contact") {
		t.Fatalf("lockdown promised retry despite persistence error:\n%s", seen)
	}
	if !strings.Contains(seen, "retry state was not saved") {
		t.Fatalf("lockdown did not report persistence error:\n%s", seen)
	}
}

func TestPolicySheetCleansUntrustedHeaderAndDoorText(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	snap := st.policySnap["s4"]
	snap.Level = "process\x1b[31mRED\x1b[0m"
	snap.Preset = "balanced\x1b]8;;https://evil.example\x07link\x1b]8;;\x07"
	snap.Unknown = "ask\r\ninjected"
	snap.Profile = "web\x1b[1mBOLD"
	snap.Rules[0].Door = "net\x1b[32mGREEN"
	st.policySnap["s4"] = snap

	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	ps := hs.m.modal.(*policySheet)
	for name, val := range map[string]string{
		"Level":   ps.snap.Level,
		"Preset":  ps.snap.Preset,
		"Unknown": ps.snap.Unknown,
		"Profile": ps.snap.Profile,
		"Door":    ps.snap.Rules[0].Door,
	} {
		if strings.ContainsAny(val, "\x1b\r\n\x07") {
			t.Errorf("cleaned %s still contains escape/control bytes: %q", name, val)
		}
	}
	raw := ps.view(hs.m)
	if strings.Contains(raw, "\x1b]8;") {
		t.Errorf("OSC hyperlink survived into policy sheet render:\n%q", raw)
	}
}

func TestPolicyAndPolicyLogSheetsRecoverOnCtrlRAfterReconnect(t *testing.T) {
	be := policyTestBackend()
	st := be.state["atlas-dev"]
	st.policyLog = map[string][]api.PolicyLogEntry{
		"s4": {{
			Time:    now.Add(-5 * time.Second).UTC().Format(time.RFC3339),
			Door:    api.DefaultPolicyDoor,
			Event:   "allow",
			Session: "s4",
			Detail:  "api.stripe.com",
		}},
	}
	hs := newHarness(t, be, 100, 24)
	hs.key("enter", "p")

	// Simulate reconnect on policy sheet.
	ps := hs.m.modal.(*policySheet)
	hc := hs.m.hostByName("atlas-dev")
	newConn := &fakeConn{be: be, name: "atlas-dev", done: make(chan struct{})}
	hc.conn = newConn
	snap := st.policySnap["s4"]
	snap.Revision++
	snap.Preset = "strict"
	st.policySnap["s4"] = snap

	// Press Ctrl+R: must rebind to newConn and fetch the refreshed snapshot.
	hs.key("ctrl+r")
	if ps.conn != newConn {
		t.Fatal("policy sheet Ctrl+R did not rebind to replacement connection")
	}
	if ps.staleErr != nil || ps.err != nil {
		t.Fatalf("policy sheet errors after Ctrl+R: staleErr=%v err=%v", ps.staleErr, ps.err)
	}
	if ps.snap == nil || ps.snap.Preset != "strict" {
		t.Fatalf("policy sheet snapshot after Ctrl+R = %+v, want Preset=strict", ps.snap)
	}
	hs.key("esc")

	// Now test policy log sheet recovery on Ctrl+R after reconnect.
	hs.do(hs.m.openPolicyLogSheet())
	pl := hs.m.modal.(*policyLogSheet)
	newConn2 := &fakeConn{be: be, name: "atlas-dev", done: make(chan struct{})}
	hc.conn = newConn2
	st.policyLog["s4"] = append(st.policyLog["s4"], api.PolicyLogEntry{
		Time:    now.UTC().Format(time.RFC3339),
		Door:    api.DefaultPolicyDoor,
		Event:   "deny",
		Session: "s4",
		Detail:  "bad.example",
	})
	hs.key("ctrl+r")
	if pl.conn != newConn2 {
		t.Fatal("policy log sheet Ctrl+R did not rebind to replacement connection")
	}
	if pl.staleErr != nil || pl.err != nil {
		t.Fatalf("policy log sheet errors after Ctrl+R: staleErr=%v err=%v", pl.staleErr, pl.err)
	}
	if len(pl.entries) != 2 {
		t.Fatalf("policy log entries after Ctrl+R = %d, want 2", len(pl.entries))
	}
}

func TestPolicySnapshotAndConnErrorsAreStructuredUserErrors(t *testing.T) {
	cases := []error{
		validatePolicySnapshot(api.PolicySnapshot{Version: 99}, nil),
		validatePolicySnapshot(api.PolicySnapshot{Version: api.PolicySnapshotVersion, Revision: 0}, nil),
		policyConnChangedError("box"),
		policyHostOfflineError("box", nil),
	}
	for _, err := range cases {
		var ue *client.UserError
		if !errors.As(err, &ue) {
			t.Errorf("err %v (%T) is not *client.UserError", err, err)
			continue
		}
		if ue.Code == "" || ue.Hint == "" {
			t.Errorf("UserError %+v missing Code or Hint", ue)
		}
	}
}
