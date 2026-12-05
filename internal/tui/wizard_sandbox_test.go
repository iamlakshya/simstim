package tui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func newSandboxHarness(t *testing.T, be *sandboxFakeBackend) *harness {
	t.Helper()
	hs := &harness{t: t, be: be.fakeBackend, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd {
		return func() tea.Msg { return timerMsg{d, msg} }
	}
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd {
		return func() tea.Msg { return fn(c.Run()) }
	}
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 80, Height: 24})
	hs.do(m.Init())
	return hs
}

type sandboxFakeConn struct {
	Conn
	features map[string]bool
	probe    api.CapProbe
	probeErr error
	prepRes  api.PrepareResult
	prepErr  error
	closed   atomic.Bool
}

func (c *sandboxFakeConn) HasFeature(name string) bool { return c.features[name] }

func (c *sandboxFakeConn) CapProbe(context.Context, string) (api.CapProbe, error) {
	return c.probe, c.probeErr
}

func (c *sandboxFakeConn) Prepare(context.Context, api.PrepareArgs) (api.PrepareResult, error) {
	return c.prepRes, c.prepErr
}

func (c *sandboxFakeConn) Close() {
	c.closed.Store(true)
	if c.Conn != nil {
		c.Conn.Close()
	}
}

type sandboxFakeBackend struct {
	*fakeBackend
	conn            *sandboxFakeConn
	rtStatus        api.RuntimeStatus
	rtLabel         string
	probeRefreshErr error
	scriptDir       string
	savedRecs       []client.RootStepRecord
	rootRuns        atomic.Int32
}

func (b *sandboxFakeBackend) Dial(ctx context.Context, h client.Host) (Conn, error) {
	base, err := b.fakeBackend.Dial(ctx, h)
	if err != nil {
		return nil, err
	}
	sc := &sandboxFakeConn{
		Conn:     base,
		features: b.conn.features,
		probe:    b.conn.probe,
		probeErr: b.conn.probeErr,
		prepRes:  b.conn.prepRes,
		prepErr:  b.conn.prepErr,
	}
	return sc, nil
}

func (b *sandboxFakeBackend) EnsureSandboxRuntime(context.Context, client.Host, Conn, string, *api.CapProbe) (engine.EnsureHostRuntimeResult, error) {
	return engine.EnsureHostRuntimeResult{
		Status:          b.rtStatus,
		RuntimeLabel:    b.rtLabel,
		ProbeRefreshErr: b.probeRefreshErr,
	}, nil
}

func (b *sandboxFakeBackend) RootApplyCmd(_ context.Context, _ client.Host, _ string) (*exec.Cmd, error) {
	b.rootRuns.Add(1)
	return exec.Command("true"), nil
}

func (b *sandboxFakeBackend) SaveRootStep(rec client.RootStepRecord) error {
	b.savedRecs = append(b.savedRecs, rec)
	return nil
}

func (b *sandboxFakeBackend) WriteRootScript(hostName, script string) (string, string, error) {
	return client.WriteRootStepScript(b.scriptDir, hostName, script)
}

func (b *sandboxFakeBackend) RefreshSSHMaster(context.Context, client.Host) {}

func TestWizardSandboxesAutoBootAndSavesPrepared(t *testing.T) {
	base := newFakeBackend()
	base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
	base.installed = true
	be := &sandboxFakeBackend{
		fakeBackend: base,
		scriptDir:   t.TempDir(),
		rtLabel:     "2026.11.0",
		conn: &sandboxFakeConn{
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
	}

	hs := newSandboxHarness(t, be)
	hs.key("a")
	hs.typeText("me@kvmbox")
	hs.key("enter", "enter") // test -> setup -> save -> sandboxes probe -> test boot -> save prepared -> ready

	wz, ok := hs.m.modal.(*wizard)
	if !ok {
		t.Fatalf("expected wizard modal, got %T", hs.m.modal)
	}
	if wz.step != wzReady || !wz.sandboxVerified || wz.host.WallFloor != api.LevelMicroVM {
		t.Fatalf("wizard state = step:%v verified:%v floor:%q err:%v", wz.step, wz.sandboxVerified, wz.host.WallFloor, wz.err)
	}
	if wz.host.Prepared == nil || wz.host.Prepared.Level != api.LevelMicroVM || wz.host.Prepared.Runtime != "2026.11.0" {
		t.Fatalf("host.Prepared = %+v", wz.host.Prepared)
	}
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "kvmbox is ready.") || !strings.Contains(screen, "microvm") || !strings.Contains(screen, "claude") {
		t.Errorf("ready screen missing floor, pinned agents or ready headline:\n%s", screen)
	}
	if wz.wantsAgents() || strings.Contains(screen, "choose agents") {
		t.Errorf("walled wizard should not offer unwalled host-install checklist (wantsAgents=%v):\n%s", wz.wantsAgents(), screen)
	}
}

func TestWizardSandboxesRootStepAndFailedBoot(t *testing.T) {
	t.Run("root step pause, untrusted print/confirm, and skip to boot", func(t *testing.T) {
		base := newFakeBackend()
		base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
		base.installed = true
		scriptDir := t.TempDir()
		be := &sandboxFakeBackend{
			fakeBackend: base,
			scriptDir:   scriptDir,
			rtStatus:    api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}},
			conn: &sandboxFakeConn{
				features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
				probe: api.CapProbe{
					OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
					UserManager: true, Linger: true, HasSetfacl: true, Sudo: true,
					KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
					Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
					Walls: []api.WallProbe{
						{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
						{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
					},
				},
				prepRes: api.PrepareResult{Level: api.LevelProcess, Driver: "process", BootMS: 120, Arch: "amd64"},
			},
		}

		hs := newSandboxHarness(t, be)
		hs.key("a")
		hs.typeText("me@lab")
		hs.key("enter", "enter") // pauses on wzSandboxes because kvm-acl/kvm-group unlock microvm

		wz := hs.m.modal.(*wizard)
		if wz.step != wzSandboxes {
			t.Fatalf("expected pause on wzSandboxes, got %v", wz.step)
		}
		hs.key("enter") // open wzRootStep
		if wz.step != wzRootStep {
			t.Fatalf("expected wzRootStep, got %v", wz.step)
		}
		// Untrusted host: Enter prints the script for the owner.
		hs.key("enter")
		if !strings.Contains(wz.rootNote, "sudo sh ") {
			t.Fatalf("expected printed script note, got %q", wz.rootNote)
		}
		entries, err := os.ReadDir(scriptDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected 1 written root script in %s, got %v (%v)", scriptDir, entries, err)
		}
		if fi, err := os.Stat(filepath.Join(scriptDir, entries[0].Name())); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("script mode = %v (%v), want 0600", fi, err)
		}

		// Press r on untrusted host opens typed confirmation; Esc cancels confirm.
		hs.key("r")
		if !wz.rootConfirm {
			t.Fatal("expected rootConfirm on untrusted host after pressing r")
		}
		hs.key("esc")
		if wz.rootConfirm || wz.step != wzRootStep {
			t.Fatalf("Esc from rootConfirm = confirm:%v step:%v", wz.rootConfirm, wz.step)
		}
		// Skip root step -> runs test boot at process level -> saves and advances to wzReady.
		hs.key("s")
		if wz.step != wzReady || !wz.sandboxVerified || wz.host.WallFloor != api.LevelProcess {
			t.Fatalf("after skip: step=%v verified=%v floor=%q err=%v", wz.step, wz.sandboxVerified, wz.host.WallFloor, wz.err)
		}
	})

	t.Run("failed test boot keeps floor empty and ready shows saved headline", func(t *testing.T) {
		base := newFakeBackend()
		base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
		base.installed = true
		be := &sandboxFakeBackend{
			fakeBackend: base,
			scriptDir:   t.TempDir(),
			conn: &sandboxFakeConn{
				features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
				probe: api.CapProbe{
					OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
					KVM:   api.KVM{Present: true, Usable: true},
					Walls: []api.WallProbe{{Driver: "chv", Level: api.LevelMicroVM, Version: "55.0", OK: true}},
				},
				prepErr: &client.UserError{Code: api.CodeSandboxBoot, Msg: "VMM failed to boot", Hint: "Run host doctor."},
			},
		}

		hs := newSandboxHarness(t, be)
		hs.key("a")
		hs.typeText("me@broken")
		hs.key("enter", "enter")

		wz := hs.m.modal.(*wizard)
		if wz.step != wzSandboxes || wz.err == nil || wz.host.WallFloor != "" {
			t.Fatalf("failed boot state: step=%v err=%v floor=%q", wz.step, wz.err, wz.host.WallFloor)
		}
		hs.key("s") // continue without verified floor
		if wz.step != wzReady || wz.sandboxVerified || wz.host.WallFloor != "" {
			t.Fatalf("after continue: step=%v verified=%v floor=%q", wz.step, wz.sandboxVerified, wz.host.WallFloor)
		}
		screen := plainScreen(hs.m)
		if !strings.Contains(screen, "broken is saved (sandbox wall not ready yet).") {
			t.Errorf("expected saved-not-ready headline:\n%s", screen)
		}
	})

	t.Run("stale sandboxProbeMsg drops freshConn without changing current wizard", func(t *testing.T) {
		hs := newHarness(t, newFakeBackend(), 80, 24)
		oldWiz := newWizard()
		curWiz := newWizard()
		curWiz.step = wzWhere
		hs.m.modal = curWiz

		leaked := &sandboxFakeConn{}
		hs.m.conns.addUnadopted(leaked)
		cmd := hs.m.update(sandboxProbeMsg{owner: oldWiz, seq: oldWiz.seq, freshConn: leaked})
		if cmd != nil {
			_ = cmd()
		}
		if !leaked.closed.Load() {
			t.Fatal("stale sandboxProbeMsg did not close its unadopted freshConn")
		}
		if curWiz.step != wzWhere || curWiz.sandboxProbe != nil {
			t.Fatalf("stale sandboxProbeMsg mutated current wizard: %+v", curWiz)
		}
	})
}

func TestWizardRootStepDefaultGuards(t *testing.T) {
	rt := api.RuntimeStatus{Items: []api.RuntimeItem{{Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64"}}}
	baseProbe := api.CapProbe{
		OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
		UserManager: true, Linger: true, HasSetfacl: true, Sudo: true,
		KVM:   api.KVM{Present: true, Usable: false, Mode: "crw-rw----", Group: "kvm"},
		Bwrap: true, BwrapVersion: "0.11.0", LandlockABI: 6, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{
			{Driver: "chv", Level: api.LevelMicroVM, OK: false, Facts: map[string]string{"kvm": "present", "kvm_usable": "false"}},
			{Driver: "process", Level: api.LevelProcess, Version: "0.11.0", OK: true},
		},
	}

	openRootStep := func(t *testing.T, host client.Host, probe api.CapProbe) (*harness, *sandboxFakeBackend, *wizard) {
		t.Helper()
		be := &sandboxFakeBackend{
			fakeBackend: newFakeBackend(),
			scriptDir:   t.TempDir(),
			rtStatus:    rt,
			conn:        &sandboxFakeConn{features: map[string]bool{"sandbox": true}, probe: probe},
		}
		hs := newSandboxHarness(t, be)
		wz := newWizard()
		wz.host = host
		wz.saved = true
		wz.step = wzRootStep
		wz.sandboxAttempted = true
		p := probe
		wz.sandboxProbe = &p
		wz.sandboxRT = rt
		wz.rootPlan = client.PlanRootSteps(probe, rt)
		hs.m.modal = wz
		return hs, be, wz
	}

	t.Run("trusted host with Started > 0 defaults Enter to print", func(t *testing.T) {
		p := baseProbe
		p.Started = 1
		hs, be, wz := openRootStep(t, client.Host{Name: "usedbox", SSH: "me@usedbox", Trusted: true}, p)

		screen := plainScreen(hs.m)
		if !strings.Contains(screen, "enter print for the owner") {
			t.Errorf("expected Enter to default to print when Started > 0:\n%s", screen)
		}
		hs.key("enter")
		if be.rootRuns.Load() != 0 {
			t.Fatal("Enter ran sudo on a host with Started > 0")
		}
		if !strings.Contains(wz.rootNote, "sudo sh ") {
			t.Fatalf("expected printed script note, got %q", wz.rootNote)
		}
	})

	t.Run("trusted host without sudo defaults to print and refuses r", func(t *testing.T) {
		p := baseProbe
		p.Sudo = false
		hs, be, wz := openRootStep(t, client.Host{Name: "nosudo", SSH: "me@nosudo", Trusted: true}, p)

		screen := plainScreen(hs.m)
		if strings.Contains(screen, "run with sudo") {
			t.Errorf("hints offered run with sudo when Sudo=false:\n%s", screen)
		}
		hs.key("enter")
		if be.rootRuns.Load() != 0 || !strings.Contains(wz.rootNote, "sudo sh ") {
			t.Fatalf("Enter with Sudo=false: runs=%d note=%q", be.rootRuns.Load(), wz.rootNote)
		}
		hs.key("r")
		if be.rootRuns.Load() != 0 || wz.err == nil || !strings.Contains(wz.err.Error(), "no sudo") {
			t.Fatalf("pressing r with Sudo=false: runs=%d err=%v", be.rootRuns.Load(), wz.err)
		}
	})

	t.Run("shared host marked trusted defaults to print and requires confirmation on r", func(t *testing.T) {
		hs, be, wz := openRootStep(t, client.Host{
			Name: "sharedbox", SSH: "me@sharedbox", Trusted: true,
			Labels: map[string]string{"tier": "shared"},
		}, baseProbe)

		screen := plainScreen(hs.m)
		if !strings.Contains(screen, "enter print for the owner") {
			t.Errorf("expected Enter to default to print on shared host:\n%s", screen)
		}
		hs.key("enter")
		if be.rootRuns.Load() != 0 || !strings.Contains(wz.rootNote, "sudo sh ") {
			t.Fatalf("Enter on shared host: runs=%d note=%q", be.rootRuns.Load(), wz.rootNote)
		}
		hs.key("r")
		if be.rootRuns.Load() != 0 || !wz.rootConfirm {
			t.Fatalf("pressing r on shared host must require typed confirmation: runs=%d confirm=%v", be.rootRuns.Load(), wz.rootConfirm)
		}
	})
}

type casFakeBackend struct {
	*sandboxFakeBackend
	casCalls int
	casErr   error
}

func (b *casFakeBackend) SaveHostIfUnchanged(ctx context.Context, expected *client.Host, h client.Host) error {
	b.casCalls++
	if expected == nil {
		return errors.New("expected snapshot was nil")
	}
	if b.casErr != nil {
		return b.casErr
	}
	return b.SaveHost(ctx, h)
}

func TestWizardSandboxSaveUsesCASAndDetectsConcurrentEdit(t *testing.T) {
	// 1. realBackend.SaveHostIfUnchanged fails closed on concurrent hosts.toml edit.
	dir := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(dir, "config"),
		StateDir:  filepath.Join(dir, "state"),
	})
	orig := client.Host{Name: "box", SSH: "me@box"}
	if err := st.SaveHost(context.Background(), orig); err != nil {
		t.Fatal(err)
	}
	concurrent := orig
	concurrent.Trusted = true
	if err := st.SaveHost(context.Background(), concurrent); err != nil {
		t.Fatal(err)
	}
	rbe := realBackend{engine: engine.New(engine.Deps{Store: st})}
	staleWrite := orig
	staleWrite.WallFloor = api.LevelProcess
	err := rbe.SaveHostIfUnchanged(context.Background(), &orig, staleWrite)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_changed" {
		t.Fatalf("SaveHostIfUnchanged after concurrent edit = %v, want host_changed", err)
	}
	gotHost, err := st.FindHost("box")
	if err != nil || !gotHost.Trusted || gotHost.WallFloor != "" {
		t.Fatalf("hosts.toml after failed CAS = (%+v, %v), want Trusted=true WallFloor=\"\"", gotHost, err)
	}

	// 2. Wizard sandbox save routes through hostCASUpdater and surfaces host_changed.
	base := newFakeBackend()
	base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
	base.installed = true
	sbe := &sandboxFakeBackend{
		fakeBackend: base,
		scriptDir:   t.TempDir(),
		conn: &sandboxFakeConn{
			features: map[string]bool{"sandbox": true, api.FeaturePrepare: true},
			probe: api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0", User: "me",
				UserManager: true, Linger: true,
				Walls: []api.WallProbe{{Driver: "bwrap", Level: api.LevelProcess, OK: true}},
			},
			prepRes: api.PrepareResult{Level: api.LevelProcess, Driver: "bwrap"},
		},
	}
	cbe := &casFakeBackend{
		sandboxFakeBackend: sbe,
		casErr: &client.UserError{
			Msg:  "box changed while the command ran, so it was not saved",
			Hint: "Run host show box.",
			Code: "host_changed",
		},
	}
	hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), cbe, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd { return func() tea.Msg { return timerMsg{d, msg} } }
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 80, Height: 24})
	hs.do(m.Init())

	hs.key("a")
	hs.typeText("me@box")
	hs.key("enter", "enter")
	wz, ok := hs.m.modal.(*wizard)
	if !ok {
		t.Fatalf("modal = %T, want *wizard", hs.m.modal)
	}
	if cbe.casCalls != 1 {
		t.Fatalf("SaveHostIfUnchanged calls = %d, want 1", cbe.casCalls)
	}
	if wz.step != wzSandboxes || wz.err == nil {
		t.Fatalf("after CAS conflict: step=%v err=%v, want wzSandboxes with error", wz.step, wz.err)
	}
	if hc := hs.m.hostByName("box"); hc == nil || hc.host.WallFloor != "" {
		t.Fatalf("CAS conflict clobbered in-memory host: %+v", hc)
	}
}

func TestWizardSandboxProbeUnsupportedHintUsesHostUpgrade(t *testing.T) {
	be := newFakeBackend()
	set := newConnSet()
	wz := newWizard()
	// fakeConn does not implement sandboxPreparer.
	fc := &fakeConn{be: be, name: "box", done: make(chan struct{})}
	msg := runSandboxProbe(context.Background(), wz, 1, be, set, client.Host{Name: "box"}, fc, "amd64", false, now, func() time.Time { return now })
	pmsg, ok := msg.(sandboxProbeMsg)
	if !ok || pmsg.err == nil {
		t.Fatalf("runSandboxProbe = %#v, want sandboxProbeMsg with error", msg)
	}
	_, hint := errText(pmsg.err)
	if !strings.Contains(hint, "host upgrade ") || strings.Contains(hint, "host add ") {
		t.Fatalf("unsupported probe hint = %q, want host upgrade", hint)
	}
}

func TestWizardOnActStartedNilHostOrSessionSetsError(t *testing.T) {
	hs := newHarness(t, newFakeBackend(), 80, 24)
	wz := newWizard()
	wz.host = client.Host{Name: "missing", SSH: "me@missing"}
	wz.step = wzRun
	wz.starting = true
	wz.seq = 1

	_ = wz.onActStarted(hs.m, actStartedMsg{owner: wz, seq: 1, s: &client.Session{ID: "s1"}})
	if wz.err == nil {
		t.Fatal("onActStarted with missing host left w.err nil")
	}

	// Host exists, but msg.s is nil with msg.err == nil.
	hs.m.hosts = append(hs.m.hosts, &hostConn{host: client.Host{Name: "box", SSH: "me@box"}})
	wz.host = client.Host{Name: "box", SSH: "me@box"}
	wz.err = nil
	wz.starting = true
	wz.seq = 2
	_ = wz.onActStarted(hs.m, actStartedMsg{owner: wz, seq: 2})
	var ue *client.UserError
	if !errors.As(wz.err, &ue) || ue.Code != "start_failed" || ue.Hint == "" {
		t.Fatalf("onActStarted with nil session: w.err = %v, want start_failed with hint", wz.err)
	}
}

func TestWizardPasteIntoNameSetsNamedAndPreservesName(t *testing.T) {
	wz := newWizard()
	wz.field = 0
	wz.paste("me@prod.example.com")
	if got := wz.in[1].value(); got != "prod.example.com" {
		t.Fatalf("after pasting target, name = %q, want prod.example.com", got)
	}

	// Focus the Name field, clear it, and paste a custom name.
	wz.field = 1
	wz.in[1].set("")
	wz.paste("my-custom")
	if !wz.named || wz.in[1].value() != "my-custom" {
		t.Fatalf("after pasting name: named=%v val=%q, want true / my-custom", wz.named, wz.in[1].value())
	}

	// Editing the Target field afterwards must not overwrite the pasted Name.
	wz.field = 0
	wz.paste("-2")
	if got := wz.in[1].value(); got != "my-custom" {
		t.Fatalf("pasted name was overwritten by follow(): got %q, want my-custom", got)
	}
}

func TestWizardSandboxProbeRefreshErrSkipsStalePreparedRecord(t *testing.T) {
	base := newFakeBackend()
	base.probe = client.Platform{OS: "linux", Arch: "amd64", Installed: true}
	base.installed = true
	be := &sandboxFakeBackend{
		fakeBackend:     base,
		rtLabel:         "2026.11.0",
		probeRefreshErr: errors.New("reprobe timed out"),
		conn: &sandboxFakeConn{
			features: map[string]bool{"sandbox": true}, // no FeaturePrepare
			probe: api.CapProbe{
				OS: "linux", Arch: "amd64", Kernel: "6.12.0",
				Walls: []api.WallProbe{{Level: api.LevelProcess, OK: true}},
			},
		},
	}
	hs := newSandboxHarness(t, be)
	hs.key("a")
	hs.typeText("me@stalebox")
	hs.key("enter", "enter")

	wz, ok := hs.m.modal.(*wizard)
	if !ok {
		t.Fatalf("expected wizard modal, got %T", hs.m.modal)
	}
	if !wz.sandboxProbeStale {
		t.Fatal("wizard did not preserve EnsureHostRuntimeResult.ProbeRefreshErr as stale probe")
	}
	if len(base.hosts) == 0 {
		t.Fatal("wizard did not save host after sandbox probe")
	}
	saved := base.hosts[len(base.hosts)-1]
	if saved.WallFloor != api.LevelProcess {
		t.Fatalf("saved WallFloor = %q, want %q", saved.WallFloor, api.LevelProcess)
	}
	if saved.Prepared != nil {
		t.Fatalf("saved Prepared = %+v, want nil when runtime probe refresh failed", saved.Prepared)
	}
}
