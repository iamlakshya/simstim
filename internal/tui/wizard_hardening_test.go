package tui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
)

type rootHandoffBackend struct {
	*sandboxFakeBackend
	mu           sync.Mutex
	cmdCtxErr    error
	saveFailLeft int
	saveCalls    int
}

func (b *rootHandoffBackend) RootApplyCmd(ctx context.Context, _ client.Host, _ string) (*exec.Cmd, error) {
	b.mu.Lock()
	b.cmdCtxErr = ctx.Err()
	b.mu.Unlock()
	b.rootRuns.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return exec.Command("true"), nil
}

func (b *rootHandoffBackend) SaveRootStep(rec client.RootStepRecord) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.saveCalls++
	if b.saveFailLeft > 0 {
		b.saveFailLeft--
		return errors.New("disk full")
	}
	b.savedRecs = append(b.savedRecs, rec)
	return nil
}

func newRootStepProbe() api.CapProbe {
	return api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
		UserManager: true, Linger: true, HasSetfacl: true, Sudo: true,
		KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}
}

func TestWizardRootStepHandoffSurvivesPauseBgAndResume(t *testing.T) {
	base := newFakeBackend()
	base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
	base.installed = true
	be := &rootHandoffBackend{
		sandboxFakeBackend: &sandboxFakeBackend{
			fakeBackend: base,
			scriptDir:   t.TempDir(),
			rtStatus:    api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}},
			conn: &sandboxFakeConn{
				features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
				probe:    newRootStepProbe(),
				prepRes:  api.PrepareResult{Level: api.LevelProcess, Driver: "process", BootMS: 50, Arch: "amd64"},
			},
		},
	}

	hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.handoff = true
	m.openBg(context.Background())
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 90, Height: 24})
	hs.do(m.Init())

	hs.key("a")
	hs.typeText("me@trustedbox")
	// Tab 3 times to field 3 (control root / trusted), toggle true, then submit.
	hs.key("tab", "tab", "tab", "y", "enter", "enter")

	wz := m.modal.(*wizard)
	if wz.step != wzSandboxes {
		t.Fatalf("expected wzSandboxes before root step, got step=%v err=%v", wz.step, wz.err)
	}
	hs.key("enter") // move to wzRootStep
	if wz.step != wzRootStep {
		t.Fatalf("expected wzRootStep, got %v", wz.step)
	}
	// Press Enter on trusted host -> queues m.pendingExec for terminal handoff.
	_, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.pendingExec == nil {
		t.Fatal("expected pendingExec to be queued in handoff mode")
	}

	// Simulate runNamed: pauseBg cancels the background context before runPendingExec runs sudo.
	m.pauseBg()

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()

	resumedModel, err := m.runPendingExec(context.Background(), devNull, devNull, false)
	if err != nil {
		t.Fatalf("runPendingExec: %v", err)
	}
	be.mu.Lock()
	ctxErr := be.cmdCtxErr
	be.mu.Unlock()
	if ctxErr != nil {
		t.Fatalf("RootApplyCmd received cancelled context: %v", ctxErr)
	}

	// Drive resumedExecModel.Init() (calls resumeAfterExec -> resumeWizardWith(true) -> Update(sandboxRootDoneMsg)).
	hs.do(resumedModel.Init())

	be.mu.Lock()
	saved := len(be.savedRecs)
	be.mu.Unlock()
	if saved != 1 {
		t.Fatalf("saved root step records = %d, want 1 (wizard step=%v err=%v)", saved, wz.step, wz.err)
	}
	if wz.err != nil && strings.Contains(wz.err.Error(), "stopped while attached") {
		t.Fatalf("resumeWizard clobbered in-flight root step: %v", wz.err)
	}
}

func TestWizardSaveRootStepFailureRetriesWithoutRerunningSudo(t *testing.T) {
	base := newFakeBackend()
	base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
	base.installed = true
	be := &rootHandoffBackend{
		saveFailLeft: 1,
		sandboxFakeBackend: &sandboxFakeBackend{
			fakeBackend: base,
			scriptDir:   t.TempDir(),
			rtStatus:    api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}},
			conn: &sandboxFakeConn{
				features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
				probe:    newRootStepProbe(),
				prepRes:  api.PrepareResult{Level: api.LevelProcess, Driver: "process", BootMS: 50, Arch: "amd64"},
			},
		},
	}

	hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd {
		return func() tea.Msg { return fn(c.Run()) }
	}
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 90, Height: 24})
	hs.do(m.Init())

	hs.key("a")
	hs.typeText("me@box")
	hs.key("tab", "tab", "tab", "y", "enter", "enter") // to wzSandboxes
	hs.key("enter")                                    // to wzRootStep
	hs.key("enter")                                    // run sudo -> SaveRootStep fails once

	wz := m.modal.(*wizard)
	if wz.step != wzRootStep {
		t.Fatalf("expected wizard to remain on wzRootStep on SaveRootStep error, got %v", wz.step)
	}
	if wz.err == nil || !strings.Contains(wz.err.Error(), "disk full") {
		t.Fatalf("expected SaveRootStep error on wzRootStep, got %v", wz.err)
	}
	if wz.rootPendingSave == nil {
		t.Fatal("expected rootPendingSave to retain record for retry")
	}
	if got := be.rootRuns.Load(); got != 1 {
		t.Fatalf("sudo runs = %d, want 1", got)
	}

	// Press Enter again -> retries SaveRootStep without re-running sudo.
	hs.key("enter")
	if got := be.rootRuns.Load(); got != 1 {
		t.Fatalf("sudo re-ran on SaveRootStep retry: runs=%d, want 1", got)
	}
	be.mu.Lock()
	saveCalls := be.saveCalls
	savedCount := len(be.savedRecs)
	be.mu.Unlock()
	if saveCalls != 2 || savedCount != 1 {
		t.Fatalf("saveCalls=%d savedCount=%d, want 2 and 1", saveCalls, savedCount)
	}
	if wz.rootPendingSave != nil {
		t.Fatal("rootPendingSave was not cleared after successful retry")
	}
}

func TestWizardFreshConnAdoptionResetsFlagsAndMonitorsDisconnect(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "me@box"}}
	be.state["box"] = &fakeHost{sessions: []client.Session{{ID: "s1", Name: "alpha", State: api.StateIdle}}}
	hs := newHarness(t, be, 90, 24)

	h := hs.m.hostByName("box")
	oldGen := h.gen
	h.listing = true
	h.pinging = true
	h.doctoring = true
	h.factsing = true

	fresh := &sandboxFakeConn{
		Conn:     &fakeConn{be: be, name: "box", done: make(chan struct{})},
		features: map[string]bool{"sandbox": true},
		probe: api.CapProbe{
			OS: "linux", Arch: "amd64",
			Walls: []api.WallProbe{{Driver: "process", Level: api.LevelProcess, OK: true}},
		},
	}
	if !hs.m.conns.addUnadopted(fresh) {
		t.Fatal("addUnadopted failed")
	}

	wz := newWizard()
	wz.host = h.host
	wz.step = wzSandboxes
	wz.run = true
	wz.seq = 7
	wz.saved = true
	hs.m.modal = wz

	cmd := wz.onSandboxProbe(hs.m, sandboxProbeMsg{
		owner:     wz,
		seq:       7,
		freshConn: fresh,
		probe:     fresh.probe,
	})
	if h.gen <= oldGen {
		t.Fatalf("h.gen did not advance: old=%d new=%d", oldGen, h.gen)
	}
	if h.conn != fresh {
		t.Fatal("freshConn was not installed on host")
	}
	// Deliver a stale sessionsMsg from oldGen: must be ignored without sticking h.listing.
	hs.send(sessionsMsg{name: "box", gen: oldGen})
	hs.do(cmd)
	if h.listing {
		t.Fatal("h.listing remained wedged after freshConn adoption")
	}
	if len(h.sessions) != 1 || h.sessions[0].ID != "s1" {
		t.Fatalf("sessions after freshConn adoption = %+v, want [s1]", h.sessions)
	}
	if hs.m.waiters.Load() == 0 {
		t.Fatal("waitDone was not started for adopted freshConn")
	}
	// Closing freshConn must trigger connDoneMsg via waitDone and mark host offline.
	fresh.Close()
	hs.do(nil)
	if h.conn == fresh {
		t.Fatal("freshConn remained attached after closing; disconnect monitor did not fire")
	}
}

type baselineFakeBackend struct {
	*fakeBackend
	sandbox              *sandboxFakeConn
	installBaselineCalls atomic.Int32
	captureCalls         atomic.Int32
	captureWarn          string
	saveErr              error
	savedMu              sync.Mutex
	savedBaseline        map[string]client.HostBaseline
}

func (b *baselineFakeBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	base, err := b.fakeBackend.Dial(ctx, h)
	if err != nil || b.sandbox == nil {
		return base, err
	}
	return &sandboxFakeConn{
		Conn:     base,
		features: b.sandbox.features,
		probe:    b.sandbox.probe,
		probeErr: b.sandbox.probeErr,
		prepRes:  b.sandbox.prepRes,
		prepErr:  b.sandbox.prepErr,
	}, nil
}

func (b *baselineFakeBackend) InstallWithBaseline(ctx context.Context, h client.Host, p client.Platform) (client.HostBaseline, bool, string, error) {
	b.installBaselineCalls.Add(1)
	if err := b.Install(ctx, h, p); err != nil {
		return client.HostBaseline{}, false, "", err
	}
	if b.captureWarn != "" {
		return client.HostBaseline{}, false, b.captureWarn, nil
	}
	return client.HostBaseline{Files: map[string]string{".bashrc": "abc"}}, true, "", nil
}

func (b *baselineFakeBackend) CaptureHostBaseline(_ context.Context, _ client.Host) (client.HostBaseline, bool, string) {
	b.captureCalls.Add(1)
	if b.captureWarn != "" {
		return client.HostBaseline{}, false, b.captureWarn
	}
	return client.HostBaseline{Files: map[string]string{".profile": "def"}}, true, ""
}

func (b *baselineFakeBackend) SaveHostBaseline(name string, bl client.HostBaseline) error {
	if b.saveErr != nil {
		return b.saveErr
	}
	b.savedMu.Lock()
	defer b.savedMu.Unlock()
	if b.savedBaseline == nil {
		b.savedBaseline = map[string]client.HostBaseline{}
	}
	b.savedBaseline[name] = bl
	return nil
}

func TestWizardCapturesAndSavesBaseline(t *testing.T) {
	t.Run("fresh install captures before install and saves", func(t *testing.T) {
		base := newFakeBackend()
		base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: false}
		be := &baselineFakeBackend{fakeBackend: base}
		hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)

		hs.key("a")
		hs.typeText("me@freshbox")
		hs.key("enter", "enter", "enter") // submit -> install prompt -> install + setup + save

		if be.installBaselineCalls.Load() != 1 {
			t.Fatalf("InstallWithBaseline calls = %d, want 1", be.installBaselineCalls.Load())
		}
		be.savedMu.Lock()
		bl, ok := be.savedBaseline["freshbox"]
		be.savedMu.Unlock()
		if !ok || bl.Files[".bashrc"] != "abc" {
			t.Fatalf("saved baseline = (%+v, %v), want .bashrc=abc", bl, ok)
		}
	})

	t.Run("already installed captures during setup and saves", func(t *testing.T) {
		base := newFakeBackend()
		base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
		base.installed = true
		be := &baselineFakeBackend{fakeBackend: base}
		hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)

		hs.key("a")
		hs.typeText("me@readybox")
		hs.key("enter", "enter") // submit -> setup + save

		if be.captureCalls.Load() != 1 {
			t.Fatalf("CaptureHostBaseline calls = %d, want 1", be.captureCalls.Load())
		}
		be.savedMu.Lock()
		bl, ok := be.savedBaseline["readybox"]
		be.savedMu.Unlock()
		if !ok || bl.Files[".profile"] != "def" {
			t.Fatalf("saved baseline = (%+v, %v), want .profile=def", bl, ok)
		}
	})

	t.Run("baseline capture failure surfaces a home baseline warning check", func(t *testing.T) {
		base := newFakeBackend()
		base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
		base.installed = true
		be := &baselineFakeBackend{
			fakeBackend: base,
			captureWarn: "Could not capture home baseline on warnbox: permission denied.",
		}
		hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)

		hs.key("a")
		hs.typeText("me@warnbox")
		hs.key("enter", "enter") // submit -> setup + save

		wz, ok := hs.m.modal.(*wizard)
		if !ok {
			t.Fatalf("modal = %T, want *wizard", hs.m.modal)
		}
		var found bool
		for _, ck := range wz.checks {
			if ck.name == "home baseline" && ck.state == ckFailed && strings.Contains(ck.detail, "permission denied") {
				found = true
			}
		}
		if !found {
			t.Fatalf("wizard checks = %+v, want failed home baseline warning check", wz.checks)
		}
	})

	t.Run("sandbox-capable setup keeps baseline capture and save warnings on final screens", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			captureWarn string
			saveErr     error
			wantSubstr  string
		}{
			{
				name:        "capture failure",
				captureWarn: "Could not capture home baseline on warnbox: permission denied.",
				wantSubstr:  "permission denied",
			},
			{
				name:       "save failure",
				saveErr:    errors.New("disk full"),
				wantSubstr: "disk full",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := newFakeBackend()
				base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
				base.installed = true
				be := &baselineFakeBackend{
					fakeBackend: base,
					sandbox: &sandboxFakeConn{
						features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
						probe: api.CapProbe{
							OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
							UserManager: true, Linger: true, KVM: api.KVM{Present: true, Usable: true},
							MemTotal: 32 << 30, Runtimes: []string{"2026.11.0"},
							Walls: []api.WallProbe{{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true}},
						},
						prepRes: api.PrepareResult{
							Level: api.LevelMicroVM, Driver: "chv", BootMS: 750,
							Runtime: "2026.11.0", Arch: "amd64", MemTotal: 32 << 30,
						},
					},
					captureWarn: tc.captureWarn,
					saveErr:     tc.saveErr,
				}
				hs := newModelHarness(t, New(context.Background(), be, Options{Now: func() time.Time { return now }}), base)
				hs.send(tea.WindowSizeMsg{Width: 120, Height: 36})

				hs.key("a")
				hs.typeText("me@warnbox")
				hs.key("enter", "enter") // submit -> setup + save -> sandboxes probe + test boot + ready

				wz, ok := hs.m.modal.(*wizard)
				if !ok {
					t.Fatalf("modal = %T, want *wizard", hs.m.modal)
				}
				if wz.step != wzReady || !wz.saved || !wz.sandboxAttempted {
					t.Fatalf("wizard state = (step=%v saved=%v sandboxAttempted=%v), want (wzReady, true, true)", wz.step, wz.saved, wz.sandboxAttempted)
				}
				ready := ansi.Strip(wz.view(hs.m))
				if !strings.Contains(ready, tc.wantSubstr) {
					t.Fatalf("ready screen lost baseline warning %q:\n%s", tc.wantSubstr, ready)
				}
				if !strings.Contains(ready, "host add") || !strings.Contains(ready, "home baseline") {
					t.Fatalf("ready screen missing actionable baseline hint:\n%s", ready)
				}
				wz.step = wzDone
				done := ansi.Strip(wz.view(hs.m))
				if !strings.Contains(done, tc.wantSubstr) || !strings.Contains(done, "host add") {
					t.Fatalf("done screen missing baseline warning and hint:\n%s", done)
				}
			})
		}
	})
}

func TestWizardCliHintQuotesArgumentsAndProbeErrorAndDetachKeyAndClock(t *testing.T) {
	wz := newWizard()
	wz.host = client.Host{
		Name:      "box",
		SSH:       "me@box;id",
		SSHConfig: "/tmp/my ssh/config",
	}
	hint := wz.cliHint()
	if !strings.Contains(hint, "'me@box;id'") || !strings.Contains(hint, "'/tmp/my ssh/config'") {
		t.Fatalf("cliHint did not shell-quote arguments: %q", hint)
	}

	// runSandboxProbe returns structured *client.UserError when conn lacks sandboxPreparer.
	be := newFakeBackend()
	msg := runSandboxProbe(context.Background(), wz, 1, be, newConnSet(), wz.host, &fakeConn{be: be, name: "box"}, "amd64", false, now, func() time.Time { return now })
	spMsg, ok := msg.(sandboxProbeMsg)
	if !ok {
		t.Fatalf("runSandboxProbe returned %T, want sandboxProbeMsg", msg)
	}
	var ue *client.UserError
	if !errors.As(spMsg.err, &ue) || ue.Code == "" || ue.Hint == "" {
		t.Fatalf("runSandboxProbe err = %v (%T), want *client.UserError with Code and Hint", spMsg.err, spMsg.err)
	}

	// buildPreparedRecord uses injected clock timestamp.
	fixed := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)
	rec := wz.buildPreparedRecord(api.LevelProcess, api.LevelProcess, api.PrepareResult{}, fixed)
	if !rec.PreparedAt.Equal(fixed) {
		t.Fatalf("PreparedAt = %v, want %v", rec.PreparedAt, fixed)
	}

	// runView renders configured detach key rather than hardcoded ctrl+\.
	m := New(context.Background(), be, Options{Now: func() time.Time { return fixed }})
	t.Cleanup(m.Close)
	m.settings.Attach.DetachKey = "ctrl+]"
	wz.act = onboard.Action{Kind: onboard.ActInstall}
	wz.act.Agent.Title = "Claude"
	wz.act.Agent.Setup = &agents.Setup{Install: "curl ... | sh"}
	wz.act.Args.Name = "install-claude"
	_, body, _ := wz.runView(m, 80)
	joined := strings.Join(body, "\n")
	if !strings.Contains(joined, "ctrl+] leaves the session running") {
		t.Fatalf("runView did not render custom detach key:\n%s", joined)
	}
}

func TestAdoptConnRefreshesDoctorOnReconnectAndFreshConn(t *testing.T) {
	var doctorCalls atomic.Int32
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "me@box"}}
	be.state["box"] = &fakeHost{
		info:     client.HostInfo{Distro: "Debian 12"},
		sessions: []client.Session{{ID: "s1", Name: "alpha", State: api.StateIdle}},
	}
	be.doctorHook = func(context.Context, string) {
		doctorCalls.Add(1)
	}
	hs := newHarness(t, be, 90, 24)

	h := hs.m.hostByName("box")
	if h.info == nil || h.info.Distro != "Debian 12" {
		t.Fatalf("initial h.info = %+v, want Debian 12", h.info)
	}
	initialCalls := doctorCalls.Load()
	if initialCalls < 1 {
		t.Fatalf("initial doctor calls = %d, want >= 1", initialCalls)
	}

	// Simulate disconnect (preserving stale h.info) followed by reconnect via onDialled.
	be.mu.Lock()
	be.state["box"].info = client.HostInfo{Distro: "Debian 13"}
	be.mu.Unlock()
	hs.send(connDoneMsg{name: "box", gen: h.gen})
	if h.info == nil {
		t.Fatal("expected onConnDone to preserve h.info while offline")
	}
	reconn := &fakeConn{be: be, name: "box", done: make(chan struct{})}
	if !hs.m.conns.addUnadopted(reconn) {
		t.Fatal("addUnadopted(reconn) failed")
	}
	hs.send(dialledMsg{name: "box", gen: h.gen, conn: reconn})
	if doctorCalls.Load() <= initialCalls {
		t.Fatalf("doctor did not run on reconnect: before=%d after=%d", initialCalls, doctorCalls.Load())
	}
	if h.info == nil || h.info.Distro != "Debian 13" {
		t.Fatalf("h.info after reconnect = %+v, want Debian 13", h.info)
	}

	// Simulate wizard.onSandboxProbe adopting a post-root-step freshConn while h.info != nil.
	beforeFresh := doctorCalls.Load()
	be.mu.Lock()
	be.state["box"].info = client.HostInfo{Distro: "Debian 14"}
	be.mu.Unlock()
	fresh := &sandboxFakeConn{
		Conn:     &fakeConn{be: be, name: "box", done: make(chan struct{})},
		features: map[string]bool{"sandbox": true},
		probe: api.CapProbe{
			OS: "linux", Arch: "amd64",
			Walls: []api.WallProbe{{Driver: "process", Level: api.LevelProcess, OK: true}},
		},
	}
	if !hs.m.conns.addUnadopted(fresh) {
		t.Fatal("addUnadopted(fresh) failed")
	}
	wz := newWizard()
	wz.host = h.host
	wz.step = wzSandboxes
	wz.run = true
	wz.seq = 9
	wz.saved = true
	hs.m.modal = wz
	cmd := wz.onSandboxProbe(hs.m, sandboxProbeMsg{
		owner:     wz,
		seq:       9,
		freshConn: fresh,
		probe:     fresh.probe,
	})
	hs.do(cmd)
	if doctorCalls.Load() <= beforeFresh {
		t.Fatalf("doctor did not run on freshConn adoption: before=%d after=%d", beforeFresh, doctorCalls.Load())
	}
	if h.info == nil || h.info.Distro != "Debian 14" {
		t.Fatalf("h.info after freshConn adoption = %+v, want Debian 14", h.info)
	}
}
