package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func TestSessionIdleDecideAndParseIdleStop(t *testing.T) {
	for _, off := range []string{"", "never", "  never  "} {
		d, err := ParseIdleStop(off)
		if err != nil || d != 0 {
			t.Errorf("ParseIdleStop(%q) = (%v, %v), want (0, nil)", off, d, err)
		}
	}
	for _, bad := range []string{"10s", "0s", "-5m", "soon"} {
		if _, err := ParseIdleStop(bad); err == nil {
			t.Errorf("ParseIdleStop(%q) unexpectedly succeeded", bad)
		}
	}
	if d, err := ParseIdleStop("30m"); err != nil || d != 30*time.Minute {
		t.Fatalf("ParseIdleStop(30m) = (%v, %v)", d, err)
	}

	t0 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	// Off by default (after == 0) never stops.
	if _, stop := SessionIdleDecide(t0.Add(24*time.Hour), t0, false, 0); stop {
		t.Fatal("SessionIdleDecide with after=0 stopped session")
	}
	// Busy resets timer and never stops.
	busyAt, stop := SessionIdleDecide(t0.Add(10*time.Minute), t0, true, 5*time.Minute)
	if stop || !busyAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("busy: got (%v, %v)", busyAt, stop)
	}
	// Idle for less than after stays running.
	busyAt, stop = SessionIdleDecide(t0.Add(14*time.Minute), busyAt, false, 5*time.Minute)
	if stop {
		t.Fatal("stopped before idle_stop elapsed")
	}
	// Idle for >= after triggers stop.
	_, stop = SessionIdleDecide(t0.Add(15*time.Minute), busyAt, false, 5*time.Minute)
	if !stop {
		t.Fatal("did not stop once idle_stop elapsed")
	}
}

func TestMicroVMUnitMemoryLimitIncludesReserve(t *testing.T) {
	const guestRAM = 2 << 30 // 2 GiB
	mVM := &Manifest{
		Limits: Limits{MemoryMax: guestRAM},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if got, want := unitMemoryLimit(mVM), sandbox.MicroVMUnitMemoryMax(guestRAM); got != want {
		t.Fatalf("microvm unitMemoryLimit = %d, want %d", got, want)
	}
	mProc := &Manifest{
		Limits: Limits{MemoryMax: guestRAM},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	if got := unitMemoryLimit(mProc); got != guestRAM {
		t.Fatalf("process unitMemoryLimit = %d, want %d", got, guestRAM)
	}
}

func TestMicroVMLazyRestoreAfterReboot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// Session 1: idle microvm from a previous boot -> lazy restore transitions
	// it cleanly to StateStopped without booting a VMM.
	mIdle := &Manifest{
		Schema:  1,
		ID:      "vmidle23",
		Name:    "idle-vm",
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:     "/work",
		Limits:  Limits{MemoryMax: 1 << 30, CPUs: 2, DiskMax: microvm.DefaultSessionDiskBytes},
		Run:     Runtime{BootID: "previous-boot-id", HolderPID: 99999, Unit: UnitName("vmidle23")},
		Status:  Status{State: StateIdle, Since: time.Now().UTC()},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Wall:    &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := mIdle.Save(); err != nil {
		t.Fatal(err)
	}

	// Session 2: explicitly stopped microvm -> stays skipped across reboot.
	mStopped := &Manifest{
		Schema:  1,
		ID:      "vmstop24",
		Name:    "stopped-vm",
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:     "/work",
		Limits:  Limits{MemoryMax: 1 << 30, CPUs: 2, DiskMax: microvm.DefaultSessionDiskBytes},
		Run:     Runtime{BootID: "previous-boot-id"},
		Status:  Status{State: StateStopped, Since: time.Now().UTC()},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Wall:    &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := mStopped.Save(); err != nil {
		t.Fatal(err)
	}

	results := Restore(false)
	byID := map[string]RestoreResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	if r := byID["vmidle23"]; r.Action != "stopped" || !strings.Contains(r.Why, "lazy restore") {
		t.Fatalf("vmidle23 restore = %+v, want Action=stopped lazy restore", r)
	}
	if r := byID["vmstop24"]; r.Action != "skipped" {
		t.Fatalf("vmstop24 restore = %+v, want Action=skipped", r)
	}

	reloaded, err := LoadManifest("vmidle23")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Status.State != StateStopped || reloaded.Run.Unit != "" || reloaded.Run.HolderPID != 0 {
		t.Fatalf("reloaded idle microvm manifest = %+v, want StateStopped with cleared Run", reloaded)
	}
}

func TestNewMicroVMWalledValidationAndManifest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	origProbe := probeMicroVMWall
	defer func() { probeMicroVMWall = origProbe }()
	origAgentsDigest := resolveMicroVMAgentsDigest
	resolveMicroVMAgentsDigest = func(context.Context, string) (string, error) { return "", nil }
	defer func() { resolveMicroVMAgentsDigest = origAgentsDigest }()
	t.Setenv("SHELL", "/bin/sh")

	// 1. Failing probe returns wall_unavailable with Hint.
	probeMicroVMWall = func(context.Context, string) (string, string, string, string, bool) {
		return "", "", "no /dev/kvm", "use process wall", false
	}
	_, err := New(NewArgs{Name: "vm1", Agent: "shell", Wall: "microvm"})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "wall_unavailable" || pe.Hint == "" {
		t.Fatalf("failing probe err = %v, want wall_unavailable", err)
	}

	// 2. Passing probe enforces minimum 16 MiB disk_max and checks stored image.
	probeMicroVMWall = func(context.Context, string) (string, string, string, string, bool) {
		return chv.DriverName, chv.PinnedVMMVersion, "", "", true
	}
	_, err = New(NewArgs{Name: "vm1", Agent: "shell", Wall: "microvm", DiskMax: 4 << 20})
	if !errors.As(err, &pe) || pe.Code != "bad_disk_max" {
		t.Fatalf("tiny disk_max err = %v, want bad_disk_max", err)
	}
	_, err = New(NewArgs{Name: "vm1", Agent: "shell", Wall: "microvm"})
	if !errors.As(err, &pe) || pe.Code != "image_missing" {
		t.Fatalf("missing image err = %v, want image_missing", err)
	}

	// 3. With the pinned default rootfs image and runtime bundle, DeferStart builds a
	// complete microvm manifest with idle_stop off by default.
	dp, err := image.DefaultForArch(runtime.GOARCH)
	if err != nil {
		t.Fatalf("DefaultForArch(%s): %v", runtime.GOARCH, err)
	}
	platHex := strings.TrimPrefix(dp.PlatformDigest, "sha256:")
	imgDir := filepath.Join(paths.ImagesDir(), platHex)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("ext4"), 0o444); err != nil {
		t.Fatal(err)
	}
	imgRec := api.ImageRecord{
		Ref:            image.DefaultRef,
		Digest:         image.DefaultDigest,
		PlatformDigest: dp.PlatformDigest,
		Arch:           runtime.GOARCH,
		RootHash:       dp.RootHash,
	}
	ib, _ := json.Marshal(imgRec)
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), ib, 0o600); err != nil {
		t.Fatal(err)
	}

	rp := chv.DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel, filepath.Join(rp.Dir, "tools.erofs")} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tb, _ := json.Marshal(microvm.ToolsRecord{Path: filepath.Join(rp.Dir, "tools.erofs"), RootHash: strings.Repeat("e", 64), DataBlocks: 64})
	if err := os.WriteFile(filepath.Join(rp.Dir, "tools.erofs.json"), tb, 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := New(NewArgs{
		Name:       "vm1",
		Agent:      "shell",
		Wall:       "microvm",
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New microvm DeferStart: %v", err)
	}
	m, err := LoadManifest(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Wall == nil || m.Wall.Level != api.LevelMicroVM || m.Wall.Driver != chv.DriverName {
		t.Fatalf("unexpected wall record: %+v", m.Wall)
	}
	if m.Wall.IdleStop != "" {
		t.Errorf("idle_stop must be off by default, got %q", m.Wall.IdleStop)
	}
	if !slices.Equal(m.Wall.StateDirs, allAgentStateDirs()) {
		t.Errorf("microvm StateDirs = %v, want allAgentStateDirs() %v", m.Wall.StateDirs, allAgentStateDirs())
	}
	if m.Image == nil || m.Image.PlatformDigest != "sha256:"+platHex || m.Limits.DiskMax != 32<<20 {
		t.Fatalf("unexpected image/limits: image=%+v limits=%+v", m.Image, m.Limits)
	}
	if len(m.Agent.Argv) == 0 || m.Agent.Argv[0] != "/bin/sh" {
		t.Fatalf("microvm shell argv = %v, want [/bin/sh]", m.Agent.Argv)
	}

	// 3a. Policy layers merge before secret classification and populate
	// IdleStop and IdleKeepMemory on the microvm manifest.
	keepMemFalse := false
	vmLayers := []api.Layer{{
		Kind: api.LayerAll,
		Sandbox: &api.LayerSandbox{
			IdleStop:       "30m",
			IdleKeepMemory: &keepMemFalse,
		},
		Network: &api.LayerNetwork{Unknown: "classify"},
		Classifier: &api.LayerClassifier{
			Judge:    "model",
			Endpoint: "https://judge.example/v1",
			Model:    "haiku",
			Key:      "JUDGE_KEY",
		},
	}}
	if _, err := New(NewArgs{
		Name:           "vm-cls-exposed",
		Agent:          "shell",
		Wall:           "microvm",
		MemoryMax:      1 << 30,
		DiskMax:        32 << 20,
		Layers:         vmLayers,
		Secrets:        map[string]api.Secret{"JUDGE_KEY": "tok"},
		ExposedSecrets: []string{"JUDGE_KEY"},
		DeferStart:     true,
	}); !errors.As(err, &pe) || pe.Code != "bad_secret" || !strings.Contains(pe.Message, "egress classifier judge key") {
		t.Fatalf("exposed layer classifier key on microvm err = %v, want bad_secret for classifier judge key", err)
	}
	infoLayerVM, err := New(NewArgs{
		Name:       "vm-layers",
		Agent:      "shell",
		Wall:       "microvm",
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		Layers:     vmLayers,
		Secrets:    map[string]api.Secret{"JUDGE_KEY": "tok"},
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New microvm with layer classifier/idle settings: %v", err)
	}
	mlv, err := LoadManifest(infoLayerVM.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mlv.Wall == nil || mlv.Wall.ClassifierKey != "JUDGE_KEY" || mlv.Wall.IdleStop != "30m" ||
		mlv.Wall.IdleKeepMemory == nil || *mlv.Wall.IdleKeepMemory {
		t.Fatalf("microvm manifest lost merged layer settings: %+v", mlv.Wall)
	}

	// 3b. Keep validation/persistence and Shell override on microvm.
	if _, err := New(NewArgs{
		Name:       "vm-bad-keep",
		Agent:      "shell",
		Wall:       "microvm",
		Keep:       []string{"../escape"},
		DeferStart: true,
	}); !errors.As(err, &pe) || pe.Code != api.KeepRefusedCode {
		t.Fatalf("bad microvm Keep err = %v, want %s", err, api.KeepRefusedCode)
	}
	infoKeepShell, err := New(NewArgs{
		Name:       "vm-keep-shell",
		Agent:      "shell",
		Wall:       "microvm",
		Shell:      "/bin/zsh",
		Keep:       []string{".config/myapp"},
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New microvm with Keep and Shell: %v", err)
	}
	mks, err := LoadManifest(infoKeepShell.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(mks.Agent.Argv) == 0 || mks.Agent.Argv[0] != "/bin/zsh" {
		t.Fatalf("microvm custom shell argv = %v, want [/bin/zsh]", mks.Agent.Argv)
	}
	if mks.Wall == nil || mks.Wall.Shell != "/bin/zsh" || len(mks.Wall.Keep) != 1 || mks.Wall.Keep[0] != ".config/myapp" {
		t.Fatalf("microvm Wall Keep/Shell = %+v, want Shell=/bin/zsh Keep=[.config/myapp]", mks.Wall)
	}

	// 4. Codex subscription auth (CODEX_AUTH_JSON) is detected both at New and
	// on StartDeferred (without calling addProcessCopyMount on chv).
	infoCodex, err := New(NewArgs{
		Name:       "vm-codex",
		Agent:      "codex",
		Wall:       "microvm",
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		DeferStart: true,
		Secrets:    map[string]api.Secret{"CODEX_AUTH_JSON": api.Secret(`{"auth_mode":"chatgpt"}`)},
	})
	if err != nil {
		t.Fatalf("New microvm codex DeferStart: %v", err)
	}
	mc, err := LoadManifest(infoCodex.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mc.Wall == nil || mc.Wall.SubscriptionAuth != "secret:CODEX_AUTH_JSON" {
		t.Fatalf("microvm codex SubscriptionAuth = %q, want secret:CODEX_AUTH_JSON", mc.Wall.SubscriptionAuth)
	}
	if len(mc.Wall.BoundSecrets) != 1 || mc.Wall.BoundSecrets[0].Name != "CODEX_AUTH_JSON" {
		t.Fatalf("microvm codex BoundSecrets = %+v, want CODEX_AUTH_JSON", mc.Wall.BoundSecrets)
	}

	// Verify StartDeferred binds secrets and detects SubscriptionAuth on a
	// microvm manifest created with empty secrets at DeferStart time.
	infoDef, err := New(NewArgs{
		Name:       "vm-def",
		Agent:      "codex",
		Wall:       "microvm",
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		DeferStart: true,
	})
	if err != nil {
		t.Fatalf("New microvm deferred empty secrets: %v", err)
	}
	origStartDeferred := startDeferredSession
	var deferredManifest *Manifest
	startDeferredSession = func(m *Manifest, _ map[string]api.Secret) (*SessionInfo, error) {
		cp := *m
		deferredManifest = &cp
		if err := m.Save(); err != nil {
			return nil, err
		}
		return &SessionInfo{ID: m.ID}, nil
	}
	t.Cleanup(func() { startDeferredSession = origStartDeferred })
	if _, err := StartDeferred(api.SessionStartArgs{
		ID:      infoDef.ID,
		Secrets: map[string]api.Secret{"CODEX_AUTH_JSON": api.Secret(`{"auth_mode":"chatgpt"}`)},
	}); err != nil {
		t.Fatalf("StartDeferred microvm: %v", err)
	}
	if deferredManifest == nil || deferredManifest.Wall == nil || deferredManifest.Wall.SubscriptionAuth != "secret:CODEX_AUTH_JSON" {
		t.Fatalf("StartDeferred microvm SubscriptionAuth = %+v, want secret:CODEX_AUTH_JSON", deferredManifest)
	}
	if len(deferredManifest.Wall.BoundSecrets) != 1 || deferredManifest.Wall.BoundSecrets[0].Name != "CODEX_AUTH_JSON" {
		t.Fatalf("StartDeferred microvm BoundSecrets = %+v, want CODEX_AUTH_JSON", deferredManifest.Wall.BoundSecrets)
	}
	if len(deferredManifest.Wall.ExtraRW) != 0 {
		t.Fatalf("StartDeferred microvm ExtraRW = %+v, want none", deferredManifest.Wall.ExtraRW)
	}
}

func TestChooseMicroVMDriverAndUnsupportedKernelError(t *testing.T) {
	// 1. On Linux 6.18 where both chv and firecracker pass, chv wins (spec 21.5).
	chvOK := wall.Probe{Driver: chv.DriverName, Level: wall.MicroVM, OK: true, Version: chv.PinnedVMMVersion, Facts: map[string]string{"kernel": "6.18.62"}}
	fcOK := wall.Probe{Driver: firecracker.DriverName, Level: wall.MicroVM, OK: true, Version: firecracker.PinnedVMMVersion, Facts: map[string]string{"kernel": "6.18.62"}}
	drv, ver, _, _, ok := chooseMicroVMFromProbes(chvOK, fcOK, "devbox")
	if !ok || drv != chv.DriverName || ver != chv.PinnedVMMVersion {
		t.Fatalf("6.18 both OK = (%q, %q, ok=%v), want chv", drv, ver, ok)
	}

	// 2. On Linux 6.1 where chv fails kernel check and firecracker passes, firecracker wins.
	chvOld := wall.Probe{Driver: chv.DriverName, Level: wall.MicroVM, OK: false, Reason: "older than 6.8", Facts: map[string]string{"kernel": "6.1.120-cloud-amd64"}}
	fc61 := wall.Probe{Driver: firecracker.DriverName, Level: wall.MicroVM, OK: true, Version: firecracker.PinnedVMMVersion, Facts: map[string]string{"kernel": "6.1.120-cloud-amd64"}}
	drv, ver, _, _, ok = chooseMicroVMFromProbes(chvOld, fc61, "devbox")
	if !ok || drv != firecracker.DriverName || ver != firecracker.PinnedVMMVersion {
		t.Fatalf("6.1 firecracker OK = (%q, %q, ok=%v), want firecracker", drv, ver, ok)
	}

	// 3. On Linux 6.6 where neither VMM supports the kernel, return spec 21.5 message + Try.
	chv66 := wall.Probe{Driver: chv.DriverName, Level: wall.MicroVM, OK: false, Reason: "older than 6.8", Facts: map[string]string{"kernel": "6.6.50-lts"}}
	fc66 := wall.Probe{Driver: firecracker.DriverName, Level: wall.MicroVM, OK: false, Reason: "unsupported", Facts: map[string]string{"kernel": "6.6.50-lts"}}
	_, _, reason, fix, ok := chooseMicroVMFromProbes(chv66, fc66, "devbox")
	if ok {
		t.Fatal("6.6 unexpectedly succeeded")
	}
	wantReason := "devbox runs Linux 6.6, and neither Cloud Hypervisor (6.8 or later) nor Firecracker (5.10, 6.1 or 6.18) supports it"
	if reason != wantReason {
		t.Errorf("6.6 reason = %q, want %q", reason, wantReason)
	}
	if !strings.Contains(fix, "host show devbox (shows what this host can run)") {
		t.Errorf("6.6 fix = %q, want host show devbox hint", fix)
	}

	// 4. Firecracker sessions receive the same microvm unit memory reserve.
	const guestRAM = 1 << 30
	mFC := &Manifest{
		Limits: Limits{MemoryMax: guestRAM},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: firecracker.DriverName},
	}
	if got, want := unitMemoryLimit(mFC), sandbox.MicroVMUnitMemoryMax(guestRAM); got != want {
		t.Fatalf("firecracker unitMemoryLimit = %d, want %d", got, want)
	}

	// 5. On an EC2 host where nitro passes alongside chv/firecracker, nitro wins (spec 5.1).
	nitroOK := wall.Probe{Driver: nitro.DriverName, Level: wall.MicroVM, OK: true, Version: firecracker.PinnedVMMVersion}
	drv, ver, _, _, ok = chooseMicroVMDrivers(nitroOK, chvOK, fcOK, "ec2")
	if !ok || drv != nitro.DriverName || ver != firecracker.PinnedVMMVersion {
		t.Fatalf("nitro+chv+fc OK = (%q, %q, ok=%v), want nitro", drv, ver, ok)
	}

	// 6. On an EC2 Nitro host with no /dev/kvm, nitro's own failure reason/fix wins over chv's "no /dev/kvm".
	nitroDenied := wall.Probe{
		Driver: nitro.DriverName, Level: wall.MicroVM, OK: false,
		Reason: "/dev/nitro_enclaves is not open to ec2-user",
		Fix:    "sudo setfacl -m u:ec2-user:rw /dev/nitro_enclaves",
		Facts:  map[string]string{"nitro_present": "true", "nitro_usable": "false"},
	}
	chvNoKVM := wall.Probe{
		Driver: chv.DriverName, Level: wall.MicroVM, OK: false,
		Reason: "no /dev/kvm",
		Facts:  map[string]string{"kvm": "absent", "kernel": "6.18.51-120.162.amzn2023.aarch64"},
	}
	_, _, reason, fix, ok = chooseMicroVMDrivers(nitroDenied, chvNoKVM, fc66, "ec2")
	if ok || reason != nitroDenied.Reason || fix != nitroDenied.Fix {
		t.Fatalf("nitro denied without kvm = (ok=%v, reason=%q, fix=%q), want nitro reason/fix", ok, reason, fix)
	}

	// 7. Nitro sessions count as microvm and receive the microvm unit memory reserve.
	mNitro := &Manifest{
		Limits: Limits{MemoryMax: guestRAM},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	if !isMicroVM(mNitro) {
		t.Fatal("isMicroVM(nitro) = false, want true")
	}
	if got, want := unitMemoryLimit(mNitro), sandbox.MicroVMUnitMemoryMax(guestRAM); got != want {
		t.Fatalf("nitro unitMemoryLimit = %d, want %d", got, want)
	}
}

func TestResolveMicroVMAgentsDigestIgnoresLegacyLatestDisk(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	// Seed a legacy pre-0061 host-installed agents disk in images/agents/latest.json
	// with no verified pinned agents in the artefact cache.
	agentsDir := ImageStore().AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyHex := strings.Repeat("c", 64)
	legacyPath := filepath.Join(agentsDir, legacyHex+".img")
	if err := os.WriteFile(legacyPath, []byte("legacy-host-agents-disk"), 0o444); err != nil {
		t.Fatal(err)
	}
	rec := api.AgentsDiskRecord{
		Digest: "sha256:" + legacyHex,
		Path:   legacyPath,
		Format: "ext4",
		Size:   23,
		Agents: []string{"claude"},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "latest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := defaultResolveMicroVMAgentsDigest(context.Background(), "")
	if err != nil {
		t.Fatalf("defaultResolveMicroVMAgentsDigest(\"\"): %v", err)
	}
	if got != "" {
		t.Fatalf("defaultResolveMicroVMAgentsDigest(\"\") = %q, want empty (must never mount legacy latest.json disk)", got)
	}
}

func TestMicroVMUnusedIDMergedSandboxCheckpointsNameAndHints(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// 1. resolveMicroVMCheckpoints probes slotVMsDirFunc() when ownAccount is true.
	slotDir := filepath.Join(home, "var-vms")
	if err := os.MkdirAll(slotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetSlotVMsDirForTest(slotDir))
	origProbeReflink := checkpointProbeReflink
	var probed []string
	checkpointProbeReflink = func(dir string) (bool, string) {
		probed = append(probed, dir)
		return true, "btrfs"
	}
	t.Cleanup(func() { checkpointProbeReflink = origProbeReflink })

	if _, off, err := resolveMicroVMCheckpoints("cp123456", nil, false); err != nil || off != "" {
		t.Fatalf("resolveMicroVMCheckpoints(ownAccount=false) = (%q, %v)", off, err)
	}
	if _, off, err := resolveMicroVMCheckpoints("cp123456", nil, true); err != nil || off != "" {
		t.Fatalf("resolveMicroVMCheckpoints(ownAccount=true) = (%q, %v)", off, err)
	}
	if len(probed) != 2 || strings.HasPrefix(probed[0], slotDir) || probed[1] != slotDir {
		t.Fatalf("probed dirs = %v, want [state-ancestor, %s]", probed, slotDir)
	}

	// 2. microVMSessionName protects ID-shaped folders and existing session IDs.
	takenID := "takenxyz"
	if err := (&Manifest{Schema: 1, ID: takenID, Name: "keep-vm"}).Save(); err != nil {
		t.Fatal(err)
	}
	if got := microVMSessionName("", "/tmp/abcd2345", "", "claude"); got != "abcd2345-s" {
		t.Fatalf("microVMSessionName(id-shaped cwd) = %q, want abcd2345-s", got)
	}
	if got := microVMSessionName("", "", "/work/abcd2345", "claude"); got != "abcd2345-s" {
		t.Fatalf("microVMSessionName(id-shaped guest) = %q, want abcd2345-s", got)
	}
	if got := microVMSessionName("", "/tmp/"+takenID, "", "claude"); got != takenID+"-s" {
		t.Fatalf("microVMSessionName(existing id) = %q, want %s-s", got, takenID)
	}
	for _, fallback := range []string{"", "~", "/", "."} {
		if got := microVMSessionName("", fallback, "", "claude"); got != "claude" {
			t.Fatalf("microVMSessionName(%q) = %q, want claude", fallback, got)
		}
	}

	// 3. chooseMicroVMDrivers sanitises unsafe host names in its Try hint.
	chv66 := wall.Probe{Driver: chv.DriverName, Level: wall.MicroVM, OK: false, Facts: map[string]string{"kernel": "6.6.50"}}
	fc66 := wall.Probe{Driver: firecracker.DriverName, Level: wall.MicroVM, OK: false, Facts: map[string]string{"kernel": "6.6.50"}}
	for _, bad := range []string{"-evil", "bad;rm -rf /", "has space", "auto"} {
		_, _, _, fix, ok := chooseMicroVMFromProbes(chv66, fc66, bad)
		if ok || strings.Contains(fix, bad) || !strings.Contains(fix, "host show <host>") {
			t.Errorf("chooseMicroVMFromProbes(%q) fix = %q, want <host> without echoing bad input", bad, fix)
		}
	}

	// 4. newMicroVMWalled uses unusedID() and writes merged sandbox policy fields.
	origProbe := probeMicroVMWall
	probeMicroVMWall = func(context.Context, string) (string, string, string, string, bool) {
		return chv.DriverName, chv.PinnedVMMVersion, "", "", true
	}
	t.Cleanup(func() { probeMicroVMWall = origProbe })
	origAgentsDigest := resolveMicroVMAgentsDigest
	resolveMicroVMAgentsDigest = func(context.Context, string) (string, error) { return "", nil }
	t.Cleanup(func() { resolveMicroVMAgentsDigest = origAgentsDigest })

	dp, err := image.DefaultForArch(runtime.GOARCH)
	if err != nil {
		t.Fatalf("DefaultForArch: %v", err)
	}
	platHex := strings.TrimPrefix(dp.PlatformDigest, "sha256:")
	imgDir := filepath.Join(paths.ImagesDir(), platHex)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "rootfs.img"), []byte("ext4"), 0o444); err != nil {
		t.Fatal(err)
	}
	ib, _ := json.Marshal(api.ImageRecord{
		Ref: image.DefaultRef, Digest: image.DefaultDigest,
		PlatformDigest: dp.PlatformDigest, Arch: runtime.GOARCH, RootHash: dp.RootHash,
	})
	if err := os.WriteFile(filepath.Join(imgDir, "image.json"), ib, 0o600); err != nil {
		t.Fatal(err)
	}
	rp := chv.DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel, filepath.Join(rp.Dir, "tools.erofs")} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tb, _ := json.Marshal(microvm.ToolsRecord{Path: filepath.Join(rp.Dir, "tools.erofs"), RootHash: strings.Repeat("e", 64), DataBlocks: 64})
	if err := os.WriteFile(filepath.Join(rp.Dir, "tools.erofs.json"), tb, 0o600); err != nil {
		t.Fatal(err)
	}

	origDraw := drawID
	draws := 0
	drawID = func() string {
		draws++
		if draws == 1 {
			return takenID
		}
		return "vmnew234"
	}
	t.Cleanup(func() { drawID = origDraw })

	tr := true
	cp4 := 4
	info, err := New(NewArgs{
		Name:       "vm-merged",
		Agent:      "shell",
		Wall:       "microvm",
		MemoryMax:  1 << 30,
		DiskMax:    32 << 20,
		DeferStart: true,
		Layers: []api.Layer{{
			Kind: api.LayerAll,
			Sandbox: &api.LayerSandbox{
				Sudo:        &tr,
				Docker:      &tr,
				System:      "keep",
				Checkpoints: &cp4,
			},
		}},
	})
	if err != nil {
		t.Fatalf("New(microvm merged): %v", err)
	}
	if info.ID != "vmnew234" {
		t.Fatalf("info.ID = %q, want vmnew234", info.ID)
	}
	m, err := LoadManifest(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Wall.Sudo || !m.Wall.Docker || m.Wall.System != "keep" || m.Wall.Checkpoints == nil || *m.Wall.Checkpoints != 4 {
		t.Fatalf("microvm manifest did not take merged sandbox fields: %+v", m.Wall)
	}
}

func TestDefaultResolveMicroVMAgentsDigestReturnsDiskBuildError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	origCached := cachedPinnedAgents
	t.Cleanup(func() { cachedPinnedAgents = origCached })
	binPath := filepath.Join(home, "fake-claude")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cachedPinnedAgents = func(string) []PinnedAgent {
		return []PinnedAgent{{
			Kind:       "claude",
			Version:    "1.0.0",
			BinaryName: "claude",
			SHA256:     strings.Repeat("a", 64),
			BinaryPath: binPath,
		}}
	}

	// Block ImageStore().AgentsDir() with a regular file so EnsureAgentsDisk fails.
	agentsDir := ImageStore().AgentsDir()
	if err := os.MkdirAll(filepath.Dir(agentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentsDir, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}

	if digest, err := defaultResolveMicroVMAgentsDigest(context.Background(), ""); err == nil {
		t.Fatalf("defaultResolveMicroVMAgentsDigest(\"\") succeeded with %q, want disk-build error", digest)
	}
}
