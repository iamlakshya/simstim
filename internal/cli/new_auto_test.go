package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestNewAutoDryRunGoldenAndJSON(t *testing.T) {
	hosttest.New(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	hosts := []client.Host{
		{Name: "box", SSH: "dev@box"},
		{Name: "nuc", SSH: "dev@nuc"},
		{Name: "vps", SSH: "dev@vps"},
		{Name: "gpu", SSH: "dev@gpu", Provider: &client.Provider{Script: "/bin/true", WakeOnAttach: true}, Place: &client.HostPlace{Features: []string{"gpu"}, Mandatory: []string{"gpu"}}},
		{Name: "mac", SSH: "dev@mac"},
	}
	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}

	origFetch := autoFetchFacts
	autoFetchFacts = func(_ context.Context, pool []client.Host, _ time.Duration) map[string]client.FactsResult {
		const gib = int64(1 << 30)
		res := map[string]client.FactsResult{}
		for _, h := range pool {
			switch h.Name {
			case "box":
				res[h.Name] = client.FactsResult{
					Host: h, Awake: true, RTT: 2 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: 64 * gib, Room: 53*gib + 320*(1<<20), DiskFree: 80 * gib, Images: []string{"sha256:1a2b3c4d"}},
				}
			case "nuc":
				res[h.Name] = client.FactsResult{
					Host: h, Awake: true, RTT: 11 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: 16 * gib, Room: 9 * gib, DiskFree: 40 * gib},
				}
			case "vps":
				res[h.Name] = client.FactsResult{
					Host: h, Awake: true, RTT: 42 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", MemTotal: 16 * gib, Room: 12 * gib, DiskFree: 40 * gib},
				}
			case "mac":
				res[h.Name] = client.FactsResult{
					Host: h, Awake: true, RTT: 1 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "arm64", Level: "microvm", MemTotal: 16 * gib, Room: 6 * gib, DiskFree: 40 * gib, OnBattery: true},
				}
			case "gpu":
				t.Errorf("gpu host with mandatory=[gpu] must not be contacted without --need gpu")
			}
		}
		return res
	}
	t.Cleanup(func() { autoFetchFacts = origFetch })

	out, errOut, err := runApart(t, "new", "auto", "--dry-run", "--agent", "claude", "--image", "agent-base@sha256:1a2b3c4d")
	if err != nil || errOut != "" {
		t.Fatalf("new auto --dry-run: err=%v stderr=%q\nstdout:\n%s", err, errOut, out)
	}

	golden := filepath.Join("testdata", "new_auto_dry_run.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read %s: %v (run go test ./internal/cli -run TestNewAutoDryRunGoldenAndJSON -update)", golden, err)
	}
	if out != string(want) {
		t.Errorf("dry-run output differs from %s:\n--- got\n%s--- want\n%s", golden, out, string(want))
	}

	// JSON output works without --detach on --dry-run and validates against place_dry_run.
	jout := okJSON(t, "new", "auto", "--dry-run", "--json", "--agent", "claude", "--image", "agent-base@sha256:1a2b3c4d")
	if err := schema.Validate("place_dry_run", []byte(jout)); err != nil {
		t.Fatalf("dry-run JSON failed place_dry_run schema validation: %v\n%s", err, jout)
	}
	var parsed struct {
		V          int                         `json:"v"`
		Chosen     string                      `json:"chosen"`
		Candidates []client.PlaceCandidateJSON `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(jout), &parsed); err != nil {
		t.Fatalf("decode dry-run JSON: %v\n%s", err, jout)
	}
	if parsed.V != 1 || parsed.Chosen != "box" || len(parsed.Candidates) != 5 {
		t.Fatalf("parsed dry-run JSON = %+v", parsed)
	}
}

func TestNewAutoPaidWakePromptAndFlags(t *testing.T) {
	hosttest.New(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	poolTrue := true
	cloud := client.Host{
		Name:    "cloud",
		Machine: &client.Machine{Provider: "e2b", ID: "sb-1"},
		Place:   &client.HostPlace{Pool: &poolTrue},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{cloud}); err != nil {
		t.Fatal(err)
	}

	const gib = int64(1 << 30)
	origFetch, origFresh, origWake := autoFetchFacts, autoFetchFresh, autoWakeHost
	t.Cleanup(func() { autoFetchFacts, autoFetchFresh, autoWakeHost = origFetch, origFresh, origWake })

	autoFetchFacts = func(_ context.Context, _ []client.Host, _ time.Duration) map[string]client.FactsResult {
		return map[string]client.FactsResult{
			"cloud": {
				Host: cloud, Stopped: true, Cached: true,
				Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 40 * gib},
			},
		}
	}

	// --no-input without --allow-wake exits 4 naming --allow-wake.
	got, code := lineErr(t, "new", "auto", "--detach", "--no-input")
	if code != 4 || !strings.Contains(got, "--allow-wake") {
		t.Fatalf("paid wake --no-input: exit %d\n%s", code, got)
	}

	// placement.wake = "never" refuses with exit 5 naming --allow-wake.
	writeConfigFiles(t, "[placement]\nwake = \"never\"\n", "")
	got, code = lineErr(t, "new", "auto", "--detach")
	if code != 5 || !strings.Contains(got, "waking is off") || !strings.Contains(got, "--allow-wake") {
		t.Fatalf("wake=never: exit %d\n%s", code, got)
	}

	// --wall process is refused on new auto with exit 5.
	writeConfigFiles(t, "", "")
	got, code = lineErr(t, "new", "auto", "--wall", "process", "--detach")
	if code != 5 || !strings.Contains(got, "gvisor is the weakest level auto accepts") {
		t.Fatalf("auto --wall process: exit %d\n%s", code, got)
	}

	// --dry-run / --need / --allow-wake on a named host fail with usage (exit 2).
	got, code = lineErr(t, "new", "cloud", "--dry-run")
	if code != 2 || !strings.Contains(got, "--need, --dry-run and --allow-wake apply only with `new auto`") {
		t.Fatalf("named --dry-run: exit %d\n%s", code, got)
	}
}

func TestConfigCheckPlacementAndHostDefaultAuto(t *testing.T) {
	hosttest.New(t)
	t.Setenv(client.DefaultHostEnv(), "")

	// config check validates [placement], [host.place], [host.prepared] and default = "auto" in hosts.toml.
	writeConfigFiles(t,
		"[placement]\nstrategy = \"pack\"\nprefer = [\"box\"]\nwake = \"always\"\n",
		"default = \"auto\"\n\n[[host]]\nname = \"box\"\nssh = \"dev@box\"\n\n[host.place]\npool = true\nfeatures = [\"gpu\"]\nmandatory = [\"gpu\"]\ncost = \"free\"\nmax_sandboxes = 4\n\n[host.prepared]\narch = \"amd64\"\nmem_total = 17179869184\nlevel = \"microvm\"\n",
	)
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 || errOut != "" || strings.Count(out, "no problems") != 2 {
		t.Fatalf("valid placement config: code=%d out=%q err=%q", code, out, errOut)
	}

	// Invalid placement values caught by config check (with near-miss suggestions).
	writeConfigFiles(t,
		"[placement]\nstrategy = \"spreads\"\nwake = \"alway\"\nprefer = [\"auto\"]\n",
		"[[host]]\nname = \"auto\"\nssh = \"dev@box\"\n\n[host.place]\ncost = \"fre\"\nmax_sandboxes = -1\n",
	)
	jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid placement config code=%d, want 1\n%s", code, jout)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) < 6 {
		t.Fatalf("expected >=6 findings for invalid placement config, got %d: %+v", len(rep.Findings), rep.Findings)
	}
	if !strings.Contains(jout, `"spread"`) || !strings.Contains(jout, `"always"`) || !strings.Contains(jout, `"free"`) {
		t.Errorf("expected suggestions in findings:\n%s", jout)
	}
}

func TestRunAutoPicksBestHost(t *testing.T) {
	hosttest.New(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv(client.DefaultHostEnv(), "")
	if err := client.SaveHosts(context.Background(), []client.Host{
		{Name: "alpha", SSH: "dev@alpha"},
		{Name: "beta", SSH: "dev@beta"},
	}); err != nil {
		t.Fatal(err)
	}

	const gib = int64(1 << 30)
	origFetch := autoFetchFacts
	autoFetchFacts = func(_ context.Context, pool []client.Host, _ time.Duration) map[string]client.FactsResult {
		res := map[string]client.FactsResult{}
		for _, h := range pool {
			room := 8 * gib
			if h.Name == "beta" {
				room = 32 * gib
			}
			res[h.Name] = client.FactsResult{
				Host: h, Awake: true, RTT: 5 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: room, DiskFree: 40 * gib},
			}
		}
		return res
	}
	t.Cleanup(func() { autoFetchFacts = origFetch })

	placeRunAuto := func(agentKind, hostFlag string) (client.Host, error) {
		cmd := Root()
		cmd.SetContext(context.Background())
		res, err := resolveAgentTargetRes(cmd, agentKind, hostFlag)
		if err != nil || !res.Auto {
			return res.Host, err
		}
		allHosts, err := storeOf(cmd).LoadHosts()
		if err != nil {
			return client.Host{}, err
		}
		settings, _, err := loadStrictSettingsPair(storeOf(cmd))
		if err != nil {
			return client.Host{}, err
		}
		req, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
			Settings: settings,
			Agent:    agentKind,
		})
		if err != nil {
			return client.Host{}, err
		}
		out, err := client.Place(cmd.Context(), allHosts, req, autoPlaceHooks(cmd, nil))
		if err != nil {
			return client.Host{}, err
		}
		if cerr := client.CancelPlacement(context.Background(), out.ReservationID); cerr != nil {
			t.Fatalf("CancelPlacement: %v", cerr)
		}
		return out.Chosen.Host, nil
	}

	// host default auto picks beta (more room).
	if err := client.SaveDefaultHost(context.Background(), client.HostAuto); err != nil {
		t.Fatal(err)
	}
	h, err := placeRunAuto("claude", "")
	if err != nil || h.Name != "beta" {
		t.Fatalf("default=auto = %+v, %v; want beta", h, err)
	}

	// Explicit --host auto overrides a named default and picks beta.
	if err := client.SaveDefaultHost(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	h, err = placeRunAuto("codex", "auto")
	if err != nil || h.Name != "beta" {
		t.Fatalf("--host auto = %+v, %v; want beta", h, err)
	}
}

func TestNewAutoRecordsPlacementInLsJSON(t *testing.T) {
	newTestHost(t)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	hosts, err := client.LoadHosts()
	if err != nil || len(hosts) == 0 {
		t.Fatalf("LoadHosts = %+v, %v", hosts, err)
	}
	h := hosts[0]
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, h, false)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// Verify host.facts RPC works over the real bridge.
	if !conn.HasFeature(api.FeatureFacts) {
		t.Fatalf("expected bridge feature %q, got %v", api.FeatureFacts, conn.Features)
	}
	facts, err := conn.Facts(ctx)
	if err != nil {
		t.Fatalf("conn.Facts: %v", err)
	}
	if facts.OS == "" || facts.Arch == "" {
		t.Fatalf("unexpected facts: %+v", facts)
	}

	// Start a session with PlacedBy="auto" and PlaceReason, then verify `ls --json` shows both.
	s, err := conn.NewSession(ctx, client.NewArgs{
		Name:        "auto-check",
		Argv:        []string{"/bin/sh", "-c", "exec sleep 60"},
		Cwd:         t.TempDir(),
		PlacedBy:    client.HostAuto,
		PlaceReason: "awake, near, most room",
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dcancel()
		_, _ = conn.Delete(dctx, s.ID)
	})

	jout := okJSON(t, "ls", "--json")
	var lists []struct {
		Host     string           `json:"host"`
		Sessions []client.Session `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(jout), &lists); err != nil {
		t.Fatalf("unmarshal ls --json: %v\n%s", err, jout)
	}
	found := false
	for _, hl := range lists {
		for _, row := range hl.Sessions {
			if row.ID == s.ID {
				found = true
				if row.PlacedBy != client.HostAuto || row.PlaceReason != "awake, near, most room" {
					t.Fatalf("ls --json row placement = (%q, %q), want (auto, awake, near, most room)", row.PlacedBy, row.PlaceReason)
				}
			}
		}
	}
	if !found {
		t.Fatalf("session %s not found in ls --json:\n%s", s.ID, jout)
	}
}

func TestNewAutoWallGVisorOnMicroVMFloorAndRuntimeMissing(t *testing.T) {
	const gib = int64(1 << 30)

	t.Run("new auto --wall gvisor lands on microvm-floor host and starts at microvm", func(t *testing.T) {
		_, tr := withFake(t, nil)
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		kvm := client.Host{
			Name:      "kvmbox",
			WallFloor: api.LevelMicroVM,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-kvm"},
		}
		if err := client.SaveHosts(context.Background(), []client.Host{kvm}); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var gotNew api.NewArgs
		tr.NewID = "abcd2345"
		tr.OnNew = func(a api.NewArgs) {
			mu.Lock()
			gotNew = a
			mu.Unlock()
		}
		origFetch := autoFetchFacts
		autoFetchFacts = func(_ context.Context, _ []client.Host, _ time.Duration) map[string]client.FactsResult {
			return map[string]client.FactsResult{
				"kvmbox": {
					Host: kvm, Awake: true, RTT: 3 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 * gib, DiskFree: 40 * gib},
				},
			}
		}
		t.Cleanup(func() { autoFetchFacts = origFetch })

		jout := okJSON(t, "new", "auto", "--wall", "gvisor", "--detach", "--json", "--agent", "claude", "--name", "gv-on-vm")
		mu.Lock()
		got := gotNew
		mu.Unlock()
		if got.Wall != api.LevelMicroVM {
			t.Fatalf("new args wall = %q, want microvm (no wall_floor refusal)\njson:\n%s", got.Wall, jout)
		}
		if got.PlacedBy != client.HostAuto {
			t.Fatalf("placed_by = %q, want auto", got.PlacedBy)
		}
	})

	t.Run("runtime-missing candidate with pre-install gvisor facts installs runtime and starts microvm", func(t *testing.T) {
		_, tr := withFake(t, nil)
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		tr.Features = []string{"sandbox", "runtime"}
		kvm := client.Host{
			Name:      "kvmbox",
			WallFloor: api.LevelMicroVM,
			Machine:   &client.Machine{Provider: "fake", ID: "fake-kvm"},
		}
		if err := client.SaveHosts(context.Background(), []client.Host{kvm}); err != nil {
			t.Fatal(err)
		}
		payload := []byte("fake-vmm-binary")
		sum := sha256.Sum256(payload)
		hexSum := hex.EncodeToString(sum[:])

		origManifest := runtimeManifestFunc
		runtimeManifestFunc = func() api.RuntimeManifest {
			return api.RuntimeManifest{
				Runtime: "test-rt",
				Items: []api.RuntimeAsset{{
					Kind: "vmm", Name: "cloud-hypervisor", Arch: "amd64",
					URL: "https://example.invalid/chv", SHA256: hexSum, Size: int64(len(payload)),
				}},
			}
		}
		t.Cleanup(func() { runtimeManifestFunc = origManifest })

		var mu sync.Mutex
		runtimeFetched := false
		reachableTrue := true
		var gotNew api.NewArgs
		tr.NewID = "efgh2345"
		tr.Answers = map[string]any{
			api.OpSandboxProbe: api.CapProbe{
				OS: "linux", Arch: "amd64", ReleaseReachable: &reachableTrue,
				Walls: []api.WallProbe{{Driver: "chv", Level: api.LevelMicroVM, OK: true}},
			},
			api.OpRuntimeStatus: api.RuntimeStatusResult{
				Files: map[string]int64{},
			},
			api.OpRuntimeFetch: api.RuntimeInstallResult{
				Runtime: "test-rt",
				Installed: []api.RuntimeInstalledFile{{
					Kind: "vmm", Name: "cloud-hypervisor", SHA256: hexSum, Size: int64(len(payload)),
				}},
			},
		}
		tr.OnRequest = func(op string) {
			if op == api.OpRuntimeFetch {
				mu.Lock()
				runtimeFetched = true
				mu.Unlock()
			}
		}
		tr.OnNew = func(a api.NewArgs) {
			mu.Lock()
			gotNew = a
			mu.Unlock()
		}

		origFetch := autoFetchFacts
		autoFetchFacts = func(_ context.Context, _ []client.Host, _ time.Duration) map[string]client.FactsResult {
			return map[string]client.FactsResult{
				"kvmbox": {
					Host: kvm, Awake: true, RTT: 3 * time.Millisecond,
					Facts: &api.HostFacts{
						Arch: "amd64", Level: api.LevelGVisor, Room: 16 * gib, DiskFree: 40 * gib,
						Health: []api.Health{{ID: "runtime-missing", Severity: "blocks_new", Level: api.LevelMicroVM}},
					},
				},
			}
		}
		t.Cleanup(func() { autoFetchFacts = origFetch })

		jout := okJSON(t, "new", "auto", "--detach", "--json", "--agent", "claude", "--name", "rt-miss")
		mu.Lock()
		fetched := runtimeFetched
		got := gotNew
		mu.Unlock()
		if !fetched {
			t.Fatalf("expected EnsureRuntime to install missing runtime before start")
		}
		if got.Wall != api.LevelMicroVM {
			t.Fatalf("new args wall = %q, want microvm\njson:\n%s", got.Wall, jout)
		}
	})
}

func TestRunAutoRetriesNoRoomPassesNeedAndWallGVisorOnMicroVMFloor(t *testing.T) {
	const gib = int64(1 << 30)
	_, tr := withFake(t, nil)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	hostA := client.Host{Name: "alpha", WallFloor: api.LevelMicroVM, Machine: &client.Machine{Provider: "fake", ID: "fake-a"}}
	hostB := client.Host{Name: "beta", WallFloor: api.LevelMicroVM, Machine: &client.Machine{Provider: "fake", ID: "fake-b"}}
	hosts := []client.Host{hostA, hostB}
	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}

	origHooks := activeLocalHooks
	activeLocalHooks = defaultLocalSessionHooks()
	activeLocalHooks.PrepareMirror = func(_ context.Context, _ *cobra.Command, _ client.Host, _ client.Settings, _ agents.Agent, _ string) (*localMirrorPlan, error) {
		return &localMirrorPlan{Cwd: "/work", DefaultName: "repo"}, nil
	}
	t.Cleanup(func() { activeLocalHooks = origHooks })

	origFetch := autoFetchFacts
	autoFetchFacts = func(_ context.Context, pool []client.Host, _ time.Duration) map[string]client.FactsResult {
		res := map[string]client.FactsResult{}
		for _, h := range pool {
			room := 32 * gib
			if h.Name == "beta" {
				room = 16 * gib
			}
			res[h.Name] = client.FactsResult{
				Host: h, Awake: true, RTT: 4 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: room, DiskFree: 40 * gib},
			}
		}
		return res
	}
	t.Cleanup(func() { autoFetchFacts = origFetch })

	var mu sync.Mutex
	attempts := 0
	var gotNew api.NewArgs
	tr.NewID = "run23456"
	tr.OnNew = func(a api.NewArgs) {
		mu.Lock()
		attempts++
		attempt := attempts
		gotNew = a
		mu.Unlock()
		if attempt == 1 {
			tr.Fail(api.OpNew, &proto.Error{Code: api.CodeNoRoom, Message: "no room on alpha", Hint: "try another host"})
		} else {
			tr.Fail(api.OpNew, nil)
		}
	}

	ag, _ := agents.Find("claude")
	cmd := Root()
	cmd.SetContext(context.Background())
	chosen, sess, err := startAgentAutoSessionOpts(cmd, ag, client.DefaultSettings(), client.Settings{}, hosts, t.TempDir(), api.LevelGVisor, "", false, nil)
	if err != nil {
		t.Fatalf("startAgentAutoSessionOpts: %v", err)
	}
	mu.Lock()
	gotAttempts := attempts
	got := gotNew
	mu.Unlock()
	if gotAttempts != 2 || chosen.Name != "beta" || sess == nil || sess.ID != "run23456" {
		t.Fatalf("attempts=%d chosen=%q sess=%+v, want 2 attempts landing on beta", gotAttempts, chosen.Name, sess)
	}
	if got.Wall != api.LevelMicroVM {
		t.Errorf("run --host auto --wall gvisor on microvm floor started wall=%q, want microvm", got.Wall)
	}
	if got.Need == nil || got.Need.Memory <= 0 {
		t.Errorf("run --host auto did not pass Need on NewArgs: %+v", got.Need)
	}
}

func TestNewAutoCountNoRoomHintLogic(t *testing.T) {
	const gib = int64(1 << 30)
	_, tr := withFake(t, nil)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	h := client.Host{
		Name:      "small",
		WallFloor: api.LevelGVisor,
		Machine:   &client.Machine{Provider: "fake", ID: "fake-small"},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}

	// Case 1: Host has 1.5 GiB free, requesting 2 x 2 GiB (gvisor) -> zero fit,
	// hint must suggest `new with --memory 768M` and NOT "fewer copies".
	origFetch := autoFetchFacts
	roomBytes := int64(1536 << 20)
	autoFetchFacts = func(_ context.Context, pool []client.Host, _ time.Duration) map[string]client.FactsResult {
		return map[string]client.FactsResult{
			"small": {
				Host: h, Awake: true, RTT: 2 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, MemTotal: 4 * gib, Room: roomBytes, DiskFree: 40 * gib},
			},
		}
	}
	t.Cleanup(func() { autoFetchFacts = origFetch })

	_, errOut, code := mainRun(t, "new", "auto", "--wall", "gvisor", "--memory", "2G", "--count", "2", "--", "sleep", "60")
	if code == 0 {
		t.Fatal("expected new auto --count 2 to fail with no_room when host has 1.5 GiB")
	}
	if !strings.Contains(errOut, "new with --memory 768M") || strings.Contains(strings.ToLower(errOut), "fewer copies") {
		t.Fatalf("new auto --count 2 zero-fit stderr = %q, want 'new with --memory 768M' without 'fewer copies'", errOut)
	}

	// Case 2: Host fits 1 x 2 GiB (room = 2.5 GiB), second copy fails with
	// no_room (in-flight placement consumed 2 GiB leaving 0.5 GiB) -> only
	// count is the problem, hint must say "new with fewer copies".
	roomBytes = 2560 << 20
	tr.NewID = "auto2345"
	tr.OnNew = nil
	out, errOut, code := mainRun(t, "new", "auto", "--wall", "gvisor", "--memory", "2G", "--count", "2", "--", "sleep", "60")
	if code == 0 {
		t.Fatalf("expected partial failure on 2nd copy: out=%q err=%q", out, errOut)
	}
	if !strings.Contains(errOut, "Started small/auto2345") {
		t.Errorf("partial stderr = %q, want Started small/auto2345", errOut)
	}
	if !strings.Contains(errOut, "Try: Stop a session you do not need, or new with fewer copies.") {
		t.Errorf("partial stderr = %q, want 'Try: Stop a session you do not need, or new with fewer copies.'", errOut)
	}
}

func TestNewAutoCountPartialJSONHasSchemaVersion(t *testing.T) {
	const gib = int64(1 << 30)
	_, tr := withFake(t, nil)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	h := client.Host{
		Name:      "small",
		WallFloor: api.LevelGVisor,
		Machine:   &client.Machine{Provider: "fake", ID: "fake-small"},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	origFetch := autoFetchFacts
	autoFetchFacts = func(_ context.Context, _ []client.Host, _ time.Duration) map[string]client.FactsResult {
		return map[string]client.FactsResult{
			"small": {
				Host: h, Awake: true, RTT: 2 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, MemTotal: 4 * gib, Room: 2560 << 20, DiskFree: 40 * gib},
			},
		}
	}
	t.Cleanup(func() { autoFetchFacts = origFetch })

	tr.NewID = "auto2346"
	out, errOut, code := mainRun(t, "new", "auto", "--wall", "gvisor", "--memory", "2G", "--count", "2", "--json", "--", "sleep", "60")
	if code == 0 {
		t.Fatalf("expected partial failure exit code, got 0: out=%q err=%q", out, errOut)
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(out), &items); err != nil || len(items) != 2 {
		t.Fatalf("count --json output = %q, err = %v", out, err)
	}
	if err := schema.ValidateCLIOutput("session", items[0]); err != nil {
		t.Fatalf("item[0] session schema: %v\n%s", err, items[0])
	}
	if err := schema.Validate("count_error", items[1]); err != nil {
		t.Fatalf("item[1] count_error schema: %v\n%s", err, items[1])
	}
	var ce schema.CountError
	if err := json.Unmarshal(items[1], &ce); err != nil || ce.V != schema.Version {
		t.Fatalf("count_error = %+v (raw %s), want V=%d", ce, items[1], schema.Version)
	}
}
