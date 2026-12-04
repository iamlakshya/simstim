package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
)

type captureNewSessionConn struct {
	calls      []client.NewArgs
	hasSandbox bool
	probeLevel string
}

func (c *captureNewSessionConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	c.calls = append(c.calls, a)
	return &client.Session{ID: "abcd2345", Name: "sess", Alive: true, State: api.StateWorking}, nil
}

func (c *captureNewSessionConn) HasFeature(feat string) bool {
	return feat == "sandbox" && c.hasSandbox
}

func (c *captureNewSessionConn) CapProbe(context.Context, string) (api.CapProbe, error) {
	lvl := c.probeLevel
	if lvl == "" {
		lvl = api.LevelProcess
	}
	return api.CapProbe{
		Walls: []api.WallProbe{{Driver: lvl, Level: lvl, OK: true}},
	}, nil
}

func (c *captureNewSessionConn) Close() {}

func TestLockedDockerAndKeepSystemRefuseFlags(t *testing.T) {
	t.Parallel()
	eng, st := newIsolatedEngine(t)
	cfg := `[lock.sandbox]
docker = false
system = "reset"
`
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", SSH: "box", WallFloor: api.LevelProcess}

	for _, tc := range []struct {
		name string
		req  StartSessionRequest
	}{
		{name: "docker flag", req: StartSessionRequest{Host: h, Docker: true}},
		{name: "keep-system flag", req: StartSessionRequest{Host: h, KeepSystem: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &captureNewSessionConn{}
			req := tc.req
			req.Conn = fc
			req.SkipResources = true
			req.SkipRuntimeUpgrade = true
			req.LoadSetupAnswers = func(string) client.SetupAnswers { return client.SetupAnswers{} }
			req.LoadGrantAnswers = func(string) client.GrantAnswers { return client.GrantAnswers{} }
			_, err := eng.StartSession(context.Background(), req, nil)
			var ue *client.UserError
			if !errors.As(err, &ue) || ue.Code != "policy_locked" {
				t.Fatalf("StartSession(%s) err = %v, want policy_locked", tc.name, err)
			}
			if len(fc.calls) != 0 {
				t.Fatalf("NewSession called despite policy_locked: %d", len(fc.calls))
			}
		})
	}

	// Authoritative enforcement clears pre-populated booleans when merged policy locks false/reset.
	a := client.NewArgs{Docker: true, KeepSystem: true, Sudo: true}
	f := false
	applyMergedPolicySandbox(&a, api.LayerSandbox{Docker: &f, Sudo: &f, System: "reset"})
	if a.Docker || a.KeepSystem || a.Sudo {
		t.Fatalf("expected authoritative false/reset enforcement, got Docker=%v KeepSystem=%v Sudo=%v",
			a.Docker, a.KeepSystem, a.Sudo)
	}
}

func TestStartAgentFolderSessionAndSimpleStartEnforcePolicyLayers(t *testing.T) {
	t.Parallel()
	eng, st := newIsolatedEngine(t)
	cfg := `[lock.sandbox]
preset = "locked"
`
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SetLaptopLockdown(context.Background(), true, "box"); err != nil {
		t.Fatal(err)
	}

	// BaseArgs route (launcher) must populate Layers, lock preset, and include lockdown.
	fc := &captureNewSessionConn{}
	_, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:               client.Host{Name: "box", SSH: "box", WallFloor: api.LevelProcess},
		Conn:               fc,
		SkipResources:      true,
		SkipRuntimeUpgrade: true,
		LoadSetupAnswers:   func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers:   func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("BaseArgs start: %v", err)
	}
	if len(fc.calls) != 1 || fc.calls[0].Preset != "locked" || len(fc.calls[0].Layers) == 0 {
		t.Fatalf("BaseArgs args = %+v, want locked preset and non-empty Layers", fc.calls)
	}
	if !slices.ContainsFunc(fc.calls[0].Layers, func(l api.Layer) bool { return l.Kind == api.LayerLockdown }) {
		t.Fatalf("BaseArgs missing lockdown layer: %+v", fc.calls[0].Layers)
	}

	// Locked preset refuses conflicting BaseArgs override.
	_, err = eng.StartSession(context.Background(), StartSessionRequest{
		Host:               client.Host{Name: "box", SSH: "box", WallFloor: api.LevelProcess},
		Conn:               &captureNewSessionConn{},
		BaseArgs:           &client.NewArgs{Preset: "open"},
		SkipResources:      true,
		SkipRuntimeUpgrade: true,
		LoadSetupAnswers:   func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers:   func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("conflicting simple start preset err = %v, want policy_locked", err)
	}

	// StartAgentFolderSession must also populate Layers, locked preset, and lockdown,
	// and drain pending policy/lockdown state after dialling.
	tr := &clienttest.Transport{
		Features: []string{"sandbox", api.FeatureMirror, api.FeaturePolicyReplace},
		Answers: map[string]any{
			api.OpPolicyLockdown: api.PolicyLockdownResult{},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng2, st2 := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	if err := st2.SetLaptopLockdown(context.Background(), true, "box"); err != nil {
		t.Fatal(err)
	}
	lockdownOn := true
	if err := st2.MarkPolicyPending(context.Background(), []string{"box"}, true, &lockdownOn); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", WallFloor: api.LevelProcess, Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	ag, _ := agents.Find("claude")
	var gotArgs client.NewArgs
	_, err = eng2.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:      h,
		Settings:  client.Settings{Lock: &client.LockSettings{Sandbox: &client.LockSandboxSettings{Preset: "locked"}}},
		Agent:     ag,
		LaptopDir: t.TempDir(),
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						gotArgs = a
						return &client.Session{ID: "abcd2345", Name: "ag", Alive: true}, nil
					},
				}, nil
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("StartAgentFolderSession: %v", err)
	}
	if !slices.Contains(tr.Requests(), api.OpPolicyLockdown) {
		t.Fatalf("StartAgentFolderSession did not drain pending lockdown; requests = %v", tr.Requests())
	}
	pf, err := st2.LoadPolicyPending()
	if err != nil {
		t.Fatalf("LoadPolicyPending: %v", err)
	}
	if _, stillPending := pf.Hosts["box"]; stillPending {
		t.Fatalf("box still pending after StartAgentFolderSession drain: %+v", pf.Hosts["box"])
	}
	if gotArgs.Preset != "locked" || len(gotArgs.Layers) == 0 {
		t.Fatalf("StartAgentFolderSession args = %+v, want locked preset and non-empty Layers", gotArgs)
	}
	if !slices.ContainsFunc(gotArgs.Layers, func(l api.Layer) bool { return l.Kind == api.LayerLockdown }) {
		t.Fatalf("StartAgentFolderSession missing lockdown layer: %+v", gotArgs.Layers)
	}

	// Drain failures on folder-session start must propagate rather than proceed.
	if err := os.WriteFile(st2.PolicyPendingPath(), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = eng2.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:      h,
		Settings:  client.DefaultSettings(),
		Agent:     ag,
		LaptopDir: t.TempDir(),
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{}, nil
			},
		},
	}, nil)
	if err == nil {
		t.Fatal("StartAgentFolderSession succeeded despite corrupt policy-pending.json")
	}
	_ = os.Remove(st2.PolicyPendingPath())

	// --wall plain passes through when unlocked on a none-floor host, and is refused when [lock.sandbox] locks wall.
	var plainArgs client.NewArgs
	noneHost := client.Host{Name: "plainbox", WallFloor: api.LevelNone, Machine: &client.Machine{Provider: "fake", ID: "fake-plain"}}
	_, err = eng2.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:      noneHost,
		Settings:  client.DefaultSettings(),
		Agent:     ag,
		LaptopDir: t.TempDir(),
		WallLevel: "plain",
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						plainArgs = a
						return &client.Session{ID: "abcd2346", Name: "ag", Alive: true}, nil
					},
				}, nil
			},
		},
	}, nil)
	if err != nil || plainArgs.Wall != "plain" {
		t.Fatalf("unlocked --wall plain start = (wall=%q, err=%v), want (plain, nil)", plainArgs.Wall, err)
	}
	_, err = eng2.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:      noneHost,
		Settings:  client.Settings{Lock: &client.LockSettings{Sandbox: &client.LockSandboxSettings{Wall: api.LevelGVisor}}},
		Agent:     ag,
		LaptopDir: t.TempDir(),
		WallLevel: "plain",
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{}, nil
			},
		},
	}, nil)
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked wall with --wall plain err = %v, want policy_locked", err)
	}
}

func TestPrepareSessionLayersUsesIsolatedStoreLockdown(t *testing.T) {
	eng, st := newIsolatedEngine(t)
	if err := st.SetLaptopLockdown(context.Background(), true, "box"); err != nil {
		t.Fatal(err)
	}
	// Point global XDG_STATE_HOME to an empty directory so DefaultStore has no lockdown.
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	pl, err := eng.prepareSessionLayers(
		client.Host{Name: "box", WallFloor: api.LevelProcess},
		client.Settings{},
		StartSessionRequest{},
		"",
		api.LevelProcess,
		nil,
	)
	if err != nil {
		t.Fatalf("prepareSessionLayers: %v", err)
	}
	if !slices.ContainsFunc(pl.layers, func(l api.Layer) bool { return l.Kind == api.LayerLockdown }) {
		t.Fatalf("expected isolated store lockdown layer, got %+v", pl.layers)
	}

	// Conversely, a second isolated engine with no lockdown must not see global lockdown.
	engClean, _ := newIsolatedEngine(t)
	if err := client.SetLaptopLockdown(true, "box"); err != nil {
		t.Fatal(err)
	}
	plClean, err := engClean.prepareSessionLayers(
		client.Host{Name: "box", WallFloor: api.LevelProcess},
		client.Settings{},
		StartSessionRequest{},
		"",
		api.LevelProcess,
		nil,
	)
	if err != nil {
		t.Fatalf("prepareSessionLayers (clean): %v", err)
	}
	if slices.ContainsFunc(plClean.layers, func(l api.Layer) bool { return l.Kind == api.LayerLockdown }) {
		t.Fatalf("isolated engine leaked global lockdown layer: %+v", plClean.layers)
	}
}

func TestStartSessionResolvesSandboxHostRule(t *testing.T) {
	t.Parallel()
	eng, st := newIsolatedEngine(t)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	hostsTOML := `default = "def"
[[host]]
name = "def"
ssh = "def"
[[host]]
name = "other"
ssh = "other"
[[host]]
name = "profhost"
ssh = "profhost"
`
	cfgTOML := `[sandbox]
profile = "base"

[profiles.base.sandbox]
host = "other"

[profiles.gpu.sandbox]
host = "profhost"
`
	if err := os.WriteFile(st.HostsPath(), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	_, raw, err := eng.resolveStartSettings(StartSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}

	h, err := eng.resolveStartHost(context.Background(), StartSessionRequest{}, raw)
	if err != nil || h.Name != "other" {
		t.Fatalf("default profile sandbox.host = (%q, %v), want other", h.Name, err)
	}
	h, err = eng.resolveStartHost(context.Background(), StartSessionRequest{Profile: "gpu"}, raw)
	if err != nil || h.Name != "profhost" {
		t.Fatalf("profile sandbox.host = (%q, %v), want profhost", h.Name, err)
	}
	h, err = eng.resolveStartHost(context.Background(), StartSessionRequest{
		Profile: "gpu",
		Sets:    []string{"sandbox.host=def"},
	}, raw)
	if err != nil || h.Name != "def" {
		t.Fatalf("--set sandbox.host = (%q, %v), want def", h.Name, err)
	}
}

func TestMergedPolicyAppliesCopyInCopyMaxAndSeedMax(t *testing.T) {
	t.Parallel()
	eng, st := newIsolatedEngine(t)
	srcDir := t.TempDir()
	smallFile := filepath.Join(srcDir, "note.txt")
	if err := os.WriteFile(smallFile, []byte(strings.Repeat("a", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgTOML := `[profiles.tight.sandbox]
copy_in = [` + `"` + filepath.ToSlash(smallFile) + `:~/note.txt"` + `]
copy_max = "4K"
seed_max = "2M"
`
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.SettingsPath(), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, rawSettings, err := eng.resolveStartSettings(StartSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", WallFloor: api.LevelProcess}

	// Profile copy_in and copy_max apply during resource preparation.
	prep := &PreparedSessionStart{
		Host:     h,
		Settings: settings,
		Req:      StartSessionRequest{Host: h, Profile: "tight"},
	}
	if err := eng.prepareResourcesForStart(context.Background(), prep, settings, rawSettings, nil); err != nil {
		t.Fatalf("prepareResourcesForStart: %v", err)
	}
	if prep.Resources == nil || prep.Resources.CopyMax != 4<<10 || len(prep.Resources.CopyItems) != 1 {
		t.Fatalf("resources = %+v, want CopyMax=4096 and 1 CopyItem", prep.Resources)
	}

	// Tighter --set sandbox.copy_max=1K rejects the 2 KiB copy_in file.
	prepTight := &PreparedSessionStart{
		Host:     h,
		Settings: settings,
		Req:      StartSessionRequest{Host: h, Profile: "tight", Sets: []string{"sandbox.copy_max=1K"}},
	}
	if err := eng.prepareResourcesForStart(context.Background(), prepTight, settings, rawSettings, nil); err == nil {
		t.Fatal("expected copy_max=1K to reject 2 KiB copy_in file")
	}

	// applyMergedSandboxToResources enforces a narrower SeedMax against staged seeds.
	res := &StartSessionResources{
		CopyMax: 4 << 10,
		Seeds:   &client.PreparedSeeds{Items: []client.PreparedSeed{{Name: "repo", Size: 3 << 20}}},
	}
	err = eng.applyMergedSandboxToResources(res, api.LayerSandbox{SeedMax: "2M"}, StartSessionRequest{})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "seed_too_big" {
		t.Fatalf("applyMergedSandboxToResources(SeedMax=2M) = %v, want seed_too_big", err)
	}
}

func TestStartSessionPolicyLayersAndLocks(t *testing.T) {
	t.Parallel()
	cfg := `
[profiles.strict]
network.unknown = "deny"

[lock]
sandbox.wall = "gvisor"
`
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	store := client.NewStore(client.Roots{
		ConfigDir:  cfgDir,
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
	})
	fc := &captureNewSessionConn{hasSandbox: true, probeLevel: api.LevelGVisor}
	eng := New(Deps{
		Store: store,
		Clock: func() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) },
	})
	h := client.Host{Name: "box", WallFloor: api.LevelGVisor}

	res, err := eng.StartSession(context.Background(), StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		Profile:          "strict",
		SkipRemember:     true,
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("StartSession with profile: %v", err)
	}
	if res.ResolvedArgs.NetworkUnknown != "deny" || res.ResolvedArgs.Profile != "strict" {
		t.Fatalf("policy layer not applied: %+v", res.ResolvedArgs)
	}

	// Weakening a locked setting fails fast before dialing.
	_, err = eng.StartSession(context.Background(), StartSessionRequest{
		Host:         client.Host{Name: "box", WallFloor: api.LevelProcess},
		Conn:         fc,
		Agent:        "shell",
		Wall:         api.LevelProcess,
		SkipRemember: true,
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked wall override err = %v, want policy_locked", err)
	}
}
