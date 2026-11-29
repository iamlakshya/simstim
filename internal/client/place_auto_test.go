package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

const gib = int64(1 << 30)

func TestParseNeedFlagAndAutoMinLevel(t *testing.T) {
	spec, err := ParseNeedFlag([]string{"arch=arm64,gpu", "tier=shared", "large-disk"})
	if err != nil {
		t.Fatalf("ParseNeedFlag: %v", err)
	}
	if spec.Arch != "arm64" || !spec.AllowShared || len(spec.Features) != 2 || spec.Features[0] != "gpu" || spec.Features[1] != "large-disk" {
		t.Fatalf("spec = %+v", spec)
	}
	for _, bad := range [][]string{{"arch="}, {"tier=own"}, {"foo=bar"}, {"bad feat"}} {
		if _, err := ParseNeedFlag(bad); err == nil {
			t.Errorf("ParseNeedFlag(%v) = nil, want error", bad)
		}
	}

	// Question 5: auto defaults to microvm, allows gvisor, never picks process or none.
	s := DefaultSettings()
	if lvl, err := ResolveAutoMinLevel(s, ""); err != nil || lvl != api.LevelMicroVM {
		t.Errorf("default = %q, %v; want microvm", lvl, err)
	}
	if lvl, err := ResolveAutoMinLevel(s, "gvisor"); err != nil || lvl != api.LevelGVisor {
		t.Errorf("--wall gvisor = %q, %v; want gvisor", lvl, err)
	}
	for _, weak := range []string{"process", "none", "plain"} {
		_, err := ResolveAutoMinLevel(s, weak)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Kind != KindRefused {
			t.Errorf("--wall %s = %v, want KindRefused", weak, err)
		}
	}
	s.Sandbox.Wall = "process"
	if lvl, err := ResolveAutoMinLevel(s, ""); err != nil || lvl != api.LevelGVisor {
		t.Errorf("config process floored = %q, %v; want gvisor", lvl, err)
	}
}

func TestFilterRulesSpec14105(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	need := api.Need{Memory: 4 * gib, CPUs: 2, Disk: 2 * gib, MinLevel: api.LevelMicroVM, Image: "img@sha256:aaaa"}
	poolFalse, poolTrue := false, true

	s := DefaultSettings()
	s.Secrets = map[string]any{"API_KEY": map[string]any{"run": "echo secret"}}

	cands := []Candidate{
		{
			Host:  Host{Name: "good", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: 32 * gib, Room: 16 * gib, DiskFree: 20 * gib, Sandboxes: 1},
		},
		{
			Host:  Host{Name: "outside-pool", Trusted: true, Place: &HostPlace{Pool: &poolFalse}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "shared-e2b", Trusted: true, Machine: &Machine{Provider: "e2b", ID: "sb1"}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "shared-explicit", Trusted: true, Labels: map[string]string{"tier": "shared"}, Place: &HostPlace{Pool: &poolTrue}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "gpu-mandatory", Trusted: true, Place: &HostPlace{Features: []string{"gpu"}, Mandatory: []string{"gpu"}}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 32 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "draining", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib, Draining: "reboot"},
		},
		{
			Host:  Host{Name: "untrusted", Trusted: false},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "process-only", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "process", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "gvisor-only", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "low-room", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 6 * gib, DiskFree: 20 * gib}, // minus 4G in-flight = 2G < 4G
		},
		{
			Host:  Host{Name: "low-disk", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 1 * gib},
		},
		{
			Host:  Host{Name: "at-cap", Trusted: true, Place: &HostPlace{MaxSandboxes: 2}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib, Sandboxes: 2},
		},
		{
			Host:  Host{Name: "drift-mem", Trusted: true, Prepared: &HostPrepared{Arch: "amd64", MemTotal: 64 * gib, Level: "microvm"}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: 128 * gib, Room: 64 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "drift-level", Trusted: true, Prepared: &HostPrepared{Arch: "amd64", MemTotal: 32 * gib, Level: "gvisor"}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: 32 * gib, Room: 16 * gib, DiskFree: 20 * gib},
		},
		{
			Host:  Host{Name: "needs-rt", Trusted: true},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", Room: 16 * gib, DiskFree: 20 * gib, Health: []api.Health{{ID: "runtime-missing", Severity: "blocks_new", Level: "microvm", Text: "missing vmm"}}},
		},
		{
			Host:   Host{Name: "offline", Trusted: true},
			Wake:   WakeClassNone,
			Reason: "offline",
		},
	}

	recent := []Placement{
		{ID: "p1", Host: "low-room", Memory: 4 * gib, At: now.Add(-15 * time.Second)},
		{ID: "p2", Host: "good", Memory: 14 * gib, At: now.Add(-90 * time.Second)},
	}

	req := PlaceRequest{Settings: s, Need: need, Secrets: []string{"API_KEY"}, Now: now}
	ok, rej := Filter(cands, need, req, recent)

	gotOK := map[string]Candidate{}
	for _, c := range ok {
		gotOK[c.Host.Name] = c
	}
	if len(gotOK) != 3 || !gotOK["good"].Host.Trusted || !gotOK["shared-explicit"].Host.Trusted || !gotOK["needs-rt"].NeedsRuntime {
		t.Fatalf("passed = %v, want good, shared-explicit, needs-rt(NeedsRuntime=true)", gotOK)
	}

	gotRej := map[string]Candidate{}
	for _, c := range rej {
		gotRej[c.Host.Name] = c
	}
	for _, name := range []string{"outside-pool", "shared-e2b", "gpu-mandatory", "draining", "untrusted", "process-only", "gvisor-only", "low-room", "low-disk", "at-cap", "drift-mem", "drift-level", "offline"} {
		if _, found := gotRej[name]; !found {
			t.Errorf("expected %q to be rejected", name)
		}
	}
	if gotRej["drift-mem"].Warning == "" || gotRej["drift-level"].Warning == "" {
		t.Errorf("expected warnings on prepared drift: mem=%q level=%q", gotRej["drift-mem"].Warning, gotRej["drift-level"].Warning)
	}

	// Microvm-scoped blocks_new item does NOT reject a gvisor request.
	gvisorNeed := api.Need{Memory: 4 * gib, MinLevel: api.LevelGVisor}
	gvCands := []Candidate{{
		Host: Host{Name: "kvm-broken", Trusted: true},
		Wake: WakeClassAwake,
		Facts: &api.HostFacts{
			Arch: "amd64", Level: "gvisor", Room: 16 * gib, DiskFree: 20 * gib,
			Health: []api.Health{{ID: "kvm-gone", Severity: "blocks_new", Level: "microvm", Text: "no /dev/kvm"}},
		},
	}}
	gvOK, gvRej := Filter(gvCands, gvisorNeed, PlaceRequest{Settings: s, Need: gvisorNeed, Now: now}, nil)
	if len(gvOK) != 1 || len(gvRej) != 0 {
		t.Fatalf("microvm blocks_new should not reject gvisor: ok=%+v rej=%+v", gvOK, gvRej)
	}
}

func TestFilterPerHostNeedAndMissingImageDisk(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s := DefaultSettings()
	baseNeed := api.Need{Memory: 4 * gib, Disk: 2 * gib, MinLevel: api.LevelGVisor, Image: "img@sha256:bbbb"}

	cands := []Candidate{
		{
			// Host sandbox layer asks for 12G memory; host has 8G room -> rejected.
			Host:  Host{Name: "big-layer", Sandbox: &HostSandbox{Memory: "12G"}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 8 * gib, DiskFree: 20 * gib, Images: []string{"sha256:bbbb"}},
		},
		{
			// Host floor is microvm, facts only gvisor -> floor raises candidate MinLevel -> rejected.
			Host:  Host{Name: "floor-up", WallFloor: api.LevelMicroVM},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", Room: 16 * gib, DiskFree: 20 * gib, Images: []string{"sha256:bbbb"}},
		},
		{
			// Uncached image needs disk (2G) + image (3G) = 5G; host only has 4G free -> rejected.
			Host:  Host{Name: "tight-disk"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 4 * gib},
		},
		{
			// Same 4G disk free, but image IS cached -> passes!
			Host:  Host{Name: "cached-disk"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 4 * gib, Images: []string{"sha256:bbbb"}},
		},
	}
	req := PlaceRequest{Settings: s, Need: baseNeed, ImageBytes: 3 * gib, Now: now}
	ok, rej := Filter(cands, baseNeed, req, nil)
	if len(ok) != 1 || ok[0].Host.Name != "cached-disk" {
		t.Fatalf("ok = %+v, want only cached-disk; rej = %+v", ok, rej)
	}
	if len(rej) != 3 {
		t.Fatalf("rej = %+v, want 3 rejections", rej)
	}
}

func TestRankOrderSpec14105(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	need := api.Need{Memory: 4 * gib, MinLevel: "microvm", Image: "docker.io/base@sha256:abcdef1234"}

	s := DefaultSettings()
	s.Placement.Prefer = []string{"pref-host"}

	cands := []Candidate{
		{Host: Host{Name: "paid-stopped"}, Wake: WakeClassPaid, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "free-stopped"}, Wake: WakeClassFree, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "battery-host"}, Wake: WakeClassAwake, RTT: 1 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm", OnBattery: true, Images: []string{"sha256:abcdef1234"}}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "pressure-host"}, Wake: WakeClassAwake, RTT: 1 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm", PressureMem: 12}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "heavy-recent"}, Wake: WakeClassAwake, RTT: 1 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "pref-host"}, Wake: WakeClassAwake, RTT: 50 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 8 * gib},
		{Host: Host{Name: "cached-far"}, Wake: WakeClassAwake, RTT: 40 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm", Images: []string{"sha256:abcdef1234"}}, EffectiveRoom: 8 * gib},
		{Host: Host{Name: "near-big"}, Wake: WakeClassAwake, RTT: 4 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 32 * gib, EffectiveSandboxes: 2},
		{Host: Host{Name: "near-small"}, Wake: WakeClassAwake, RTT: 5 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 16 * gib, EffectiveSandboxes: 0},
		{Host: Host{Name: "far-tie-b"}, Wake: WakeClassAwake, RTT: 30 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 16 * gib, EffectiveSandboxes: 1},
		{Host: Host{Name: "far-tie-a"}, Wake: WakeClassAwake, RTT: 30 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 16 * gib, EffectiveSandboxes: 1},
	}

	recent := []Placement{
		{Host: "heavy-recent", At: now.Add(-2 * time.Minute)},
		{Host: "heavy-recent", At: now.Add(-3 * time.Minute)},
		{Host: "heavy-recent", At: now.Add(-4 * time.Minute)},
		{Host: "near-small", At: now.Add(-5 * time.Minute)},
	}

	ranked := Rank(cands, s, need, recent, now)
	wantOrder := []string{
		"pref-host", "cached-far", "near-big", "near-small", "far-tie-a", "far-tie-b",
		"battery-host", "heavy-recent", "pressure-host", "free-stopped", "paid-stopped",
	}
	if len(ranked) != len(wantOrder) {
		t.Fatalf("len(ranked) = %d, want %d", len(ranked), len(wantOrder))
	}
	for i, want := range wantOrder {
		if ranked[i].Host.Name != want {
			got := make([]string, len(ranked))
			for j, r := range ranked {
				got[j] = r.Host.Name
			}
			t.Fatalf("Rank order mismatch at %d:\n got: %v\nwant: %v", i, got, wantOrder)
		}
	}

	s.Placement.Strategy = StrategyPack
	packRanked := Rank([]Candidate{
		{Host: Host{Name: "near-big"}, Wake: WakeClassAwake, RTT: 4 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 32 * gib},
		{Host: Host{Name: "near-small"}, Wake: WakeClassAwake, RTT: 5 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 16 * gib},
	}, s, need, nil, now)
	if packRanked[0].Host.Name != "near-small" {
		t.Fatalf("pack picked %s, want near-small", packRanked[0].Host.Name)
	}
}

func TestPlaceNoRoomRetryAndNeverContactsExcludedPool(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	poolFalse := false
	hosts := []Host{
		{Name: "host-a", SSH: "a"},
		{Name: "host-b", SSH: "b"},
		{Name: "outside", SSH: "out", Place: &HostPlace{Pool: &poolFalse}},
		{Name: "shared", SSH: "sh", Labels: map[string]string{"tier": "shared"}},
	}
	var contacted, startCalls []string

	req := PlaceRequest{
		Settings: DefaultSettings(),
		Need:     api.Need{Memory: 4 * gib, CPUs: 2, MinLevel: api.LevelMicroVM},
	}
	freshData, _ := json.Marshal(map[string]any{
		"facts": api.HostFacts{Arch: "amd64", Level: "microvm", Room: 1 * gib, DiskFree: 20 * gib},
	})

	out, err := Place(context.Background(), hosts, req, PlaceHooks{
		FetchFacts: func(_ context.Context, pool []Host, _ time.Duration) map[string]FactsResult {
			res := map[string]FactsResult{}
			for _, h := range pool {
				contacted = append(contacted, h.Name)
				room := 16 * gib
				if h.Name == "host-b" {
					room = 12 * gib
				}
				res[h.Name] = FactsResult{
					Host: h, Awake: true, RTT: 5 * time.Millisecond,
					Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: room, DiskFree: 20 * gib},
				}
			}
			return res
		},
		Start: func(_ context.Context, c Candidate) (*Session, error) {
			startCalls = append(startCalls, c.Host.Name)
			if c.Host.Name == "host-a" {
				return nil, &UserError{Msg: "no room on host-a", Hint: "try another host", Code: api.CodeNoRoom, Data: freshData}
			}
			return &Session{ID: "abcd1234", Name: "work", PlacedBy: HostAuto, PlaceReason: c.Reason}, nil
		},
	})
	if err != nil {
		t.Fatalf("Place: %v", err)
	}
	if len(contacted) != 2 || contacted[0] != "host-a" || contacted[1] != "host-b" {
		t.Fatalf("contacted = %v, must never contact outside or shared hosts", contacted)
	}
	if len(startCalls) != 2 || startCalls[0] != "host-a" || startCalls[1] != "host-b" {
		t.Fatalf("startCalls = %v, want [host-a host-b]", startCalls)
	}
	if out.Chosen.Host.Name != "host-b" || out.Attempts != 2 {
		t.Fatalf("outcome = %+v", out)
	}

	entries, err := LoadPlacements(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Host != "host-b" {
		t.Fatalf("placements = %+v, want only host-b", entries)
	}
}

func TestPlaceConcurrentBurstSpreadsFiveAndFive(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	hosts := []Host{{Name: "box-a", SSH: "a"}, {Name: "box-b", SSH: "b"}}
	req := PlaceRequest{
		Settings: DefaultSettings(),
		Need:     api.Need{Memory: 4 * gib, CPUs: 2, MinLevel: api.LevelMicroVM},
	}

	counts := map[string]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, 10)

	for i := range 10 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			out, err := Place(context.Background(), hosts, req, PlaceHooks{
				FetchFacts: func(_ context.Context, pool []Host, _ time.Duration) map[string]FactsResult {
					res := map[string]FactsResult{}
					for _, h := range pool {
						res[h.Name] = FactsResult{
							Host: h, Awake: true, RTT: 4 * time.Millisecond,
							Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 20 * gib, DiskFree: 50 * gib},
						}
					}
					return res
				},
				Start: func(_ context.Context, _ Candidate) (*Session, error) {
					return &Session{ID: fmt.Sprintf("id%06d", idx), Name: "s"}, nil
				},
			})
			if err != nil {
				errs[idx] = err
				return
			}
			mu.Lock()
			counts[out.Chosen.Host.Name]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("burst call %d failed: %v", i, err)
		}
	}
	if counts["box-a"] != 5 || counts["box-b"] != 5 {
		t.Fatalf("burst distribution = %v, want 5 on box-a and 5 on box-b", counts)
	}
}

func TestFetchFactsHangingHostPastDeadline(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	orig := dialFactsHost
	dialFactsHost = func(ctx context.Context, h Host) (api.HostFacts, time.Duration, bool, error) {
		if h.Name == "hang" {
			<-ctx.Done()
			return api.HostFacts{}, 0, false, ctx.Err()
		}
		return api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib}, 3 * time.Millisecond, false, nil
	}
	t.Cleanup(func() { dialFactsHost = orig })

	hosts := []Host{{Name: "hang", SSH: "hang"}, {Name: "fast", SSH: "fast"}}
	start := time.Now()
	got := FetchFacts(context.Background(), hosts, 150*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("FetchFacts took %s, expected fast deadline", elapsed)
	}
	if !errors.Is(got["hang"].Err, context.DeadlineExceeded) {
		t.Errorf("hang err = %v, want DeadlineExceeded", got["hang"].Err)
	}
	if !got["fast"].Awake || got["fast"].Facts == nil || got["fast"].Facts.Room != 16*gib {
		t.Errorf("fast result = %+v", got["fast"])
	}
}

func TestPlaceStoppedHostUsesCachedFactsAndRefiltersAfterWake(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	cloud := Host{Name: "cloud", Machine: &Machine{Provider: "e2b", ID: "sb1"}, Place: &HostPlace{Pool: boolPtr(true)}}
	// Spec 14.10.5 step 3: stopped host passes room check before wake even if last
	// cached Room was 0, and is re-filtered with live room after waking.
	UpdateCachedFacts(context.Background(), "cloud", api.HostFacts{
		Arch: "amd64", Level: "microvm", Room: 0, DiskFree: 0,
	}, 25*time.Millisecond, false)

	asked, woke := false, false
	req := PlaceRequest{
		Settings: DefaultSettings(),
		Need:     api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM},
	}

	out, err := Place(context.Background(), []Host{cloud}, req, PlaceHooks{
		FetchFacts: func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
			return map[string]FactsResult{
				"cloud": {
					Host: cloud, Stopped: true, Cached: true,
					Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 0, DiskFree: 0},
				},
			}
		},
		ConfirmPaidWake: func(h Host) (bool, error) {
			asked = h.Name == "cloud"
			return true, nil
		},
		Wake: func(_ context.Context, h Host) error {
			woke = h.Name == "cloud"
			return nil
		},
		FetchFresh: func(_ context.Context, h Host, _ time.Duration) FactsResult {
			return FactsResult{
				Host: h, Awake: true, RTT: 20 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 12 * gib, DiskFree: 30 * gib},
			}
		},
		Start: func(_ context.Context, _ Candidate) (*Session, error) {
			return &Session{ID: "woke1234", Name: "s"}, nil
		},
	})
	if err != nil {
		t.Fatalf("Place stopped host: %v", err)
	}
	if !asked || !woke || out.Chosen.Host.Name != "cloud" {
		t.Fatalf("asked=%v woke=%v chosen=%s", asked, woke, out.Chosen.Host.Name)
	}

	// If fresh facts after wake show insufficient room, Place skips it cleanly
	// and preserves the actual post-wake rejection reason (not "refused earlier attempt").
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	outRej, err := Place(context.Background(), []Host{cloud}, req, PlaceHooks{
		FetchFacts: func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
			return map[string]FactsResult{
				"cloud": {Host: cloud, Stopped: true, Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 30 * gib}},
			}
		},
		ConfirmPaidWake: func(Host) (bool, error) { return true, nil },
		Wake:            func(context.Context, Host) error { return nil },
		FetchFresh: func(_ context.Context, h Host, _ time.Duration) FactsResult {
			return FactsResult{
				Host:  h,
				Awake: true,
				Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 1 * gib, DiskFree: 30 * gib},
			}
		},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != api.CodeNoRoom {
		t.Fatalf("post-wake refilter err = %v, want no_room", err)
	}
	foundPostWakeReason := false
	for _, r := range outRej.Rejected {
		if r.Host.Name == "cloud" && strings.Contains(r.Reason, "only 1 GiB free, need 4 GiB") {
			foundPostWakeReason = true
		}
	}
	if !foundPostWakeReason {
		t.Fatalf("post-wake rejection did not preserve room reason: %+v", outRej.Rejected)
	}

	// Post-wake filter+reserve runs atomically against placements.json: if
	// another concurrent placement already reserved the host's room, post-wake
	// refilter sees it and rejects instead of over-committing.
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if _, err := ReservePlacement(context.Background(), "cloud", 4*gib); err != nil {
		t.Fatalf("ReservePlacement: %v", err)
	}
	_, err = Place(context.Background(), []Host{cloud}, req, PlaceHooks{
		FetchFacts: func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
			return map[string]FactsResult{
				"cloud": {Host: cloud, Stopped: true, Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 30 * gib}},
			}
		},
		ConfirmPaidWake: func(Host) (bool, error) { return true, nil },
		Wake:            func(context.Context, Host) error { return nil },
		FetchFresh: func(_ context.Context, h Host, _ time.Duration) FactsResult {
			return FactsResult{
				Host:  h,
				Awake: true,
				Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 6 * gib, DiskFree: 30 * gib},
			}
		},
	})
	if !errors.As(err, &ue) || ue.Code != api.CodeNoRoom {
		t.Fatalf("post-wake atomic reserve with existing reservation err = %v, want no_room", err)
	}
}

func TestResolveAutoStartWall(t *testing.T) {
	cases := []struct {
		name     string
		cand     Candidate
		baseNeed api.Need
		want     string
	}{
		{
			name:     "wall gvisor on microvm floor host starts at microvm",
			cand:     Candidate{Host: Host{Name: "kvm", WallFloor: api.LevelMicroVM}, Need: api.Need{MinLevel: api.LevelMicroVM}, Facts: &api.HostFacts{Level: api.LevelMicroVM}},
			baseNeed: api.Need{MinLevel: api.LevelGVisor},
			want:     api.LevelMicroVM,
		},
		{
			name:     "wall gvisor on microvm floor even if candidate need unset",
			cand:     Candidate{Host: Host{Name: "kvm", WallFloor: api.LevelMicroVM}},
			baseNeed: api.Need{MinLevel: api.LevelGVisor},
			want:     api.LevelMicroVM,
		},
		{
			name:     "runtime-missing candidate with pre-install gvisor facts starts at microvm",
			cand:     Candidate{Host: Host{Name: "kvm", WallFloor: api.LevelMicroVM}, NeedsRuntime: true, Need: api.Need{MinLevel: api.LevelMicroVM}, Facts: &api.HostFacts{Level: api.LevelGVisor}},
			baseNeed: api.Need{MinLevel: api.LevelMicroVM},
			want:     api.LevelMicroVM,
		},
		{
			name:     "wall gvisor on unpinned microvm host returns auto (no downgrade)",
			cand:     Candidate{Host: Host{Name: "unpinned"}, Need: api.Need{MinLevel: api.LevelGVisor}, Facts: &api.HostFacts{Level: api.LevelMicroVM}},
			baseNeed: api.Need{MinLevel: api.LevelGVisor},
			want:     WallAuto,
		},
		{
			name:     "wall gvisor on process floor host enforces gvisor",
			cand:     Candidate{Host: Host{Name: "proc", WallFloor: api.LevelProcess}, Need: api.Need{MinLevel: api.LevelGVisor}, Facts: &api.HostFacts{Level: api.LevelGVisor}},
			baseNeed: api.Need{MinLevel: api.LevelGVisor},
			want:     api.LevelGVisor,
		},
		{
			name:     "default microvm on gvisor floor host enforces microvm",
			cand:     Candidate{Host: Host{Name: "gv", WallFloor: api.LevelGVisor}, Need: api.Need{MinLevel: api.LevelMicroVM}, Facts: &api.HostFacts{Level: api.LevelMicroVM}},
			baseNeed: api.Need{MinLevel: api.LevelMicroVM},
			want:     api.LevelMicroVM,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveAutoStartWall(tc.cand, tc.baseNeed); got != tc.want {
				t.Errorf("ResolveAutoStartWall = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSaveDefaultHostAutoInHostsTOML(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveHosts(context.Background(), []Host{{Name: "box", SSH: "dev@box"}}); err != nil {
		t.Fatal(err)
	}
	if err := SaveDefaultHost(context.Background(), "auto"); err != nil {
		t.Fatalf("SaveDefaultHost(auto): %v", err)
	}
	if def, err := LoadDefaultHost(); err != nil || def != HostAuto {
		t.Fatalf("LoadDefaultHost = %q, %v; want auto", def, err)
	}
	if err := SaveDefaultHost(context.Background(), ""); err != nil {
		t.Fatalf("SaveDefaultHost(clear): %v", err)
	}
	if def, err := LoadDefaultHost(); err != nil || def != "" {
		t.Fatalf("after clear LoadDefaultHost = %q, %v; want empty", def, err)
	}
}

func TestFactsErrorReasonHelperMissingVsOutdated(t *testing.T) {
	missingErr := &UserError{
		Msg:  "the helper is not installed on missing-box",
		Hint: "host upgrade missing-box",
		Code: "helper_missing",
		Kind: KindFailed,
	}
	outdatedErr := helperOutdatedUserError("ha", "0.1.2-oldhash", "host upgrade ha")

	if got := FactsErrorReason(missingErr); got != "helper not installed" {
		t.Fatalf("FactsErrorReason(missing) = %q, want %q", got, "helper not installed")
	}
	if got := FactsErrorReason(outdatedErr); got != "helper out of date (host upgrade ha)" {
		t.Fatalf("FactsErrorReason(outdated) = %q, want %q", got, "helper out of date (host upgrade ha)")
	}

	// BuildCandidates + Filter + Explain keep both hosts skipped with distinct reasons.
	pool := []Host{
		{Name: "missing-box", SSH: "dev@missing-box"},
		{Name: "ha", SSH: "dev@ha"},
	}
	fetched := map[string]FactsResult{
		"missing-box": {Host: pool[0], Err: missingErr},
		"ha":          {Host: pool[1], Err: outdatedErr},
	}
	need := api.Need{Memory: 4 * gib, CPUs: 2, MinLevel: api.LevelMicroVM}
	cands := BuildCandidates(pool, fetched)
	passed, rejected := Filter(cands, need, PlaceRequest{Settings: DefaultSettings()}, nil)
	if len(passed) != 0 || len(rejected) != 2 {
		t.Fatalf("Filter = (%d passed, %d rejected), want (0, 2)", len(passed), len(rejected))
	}
	table := Explain(passed, rejected, need)
	for _, want := range []string{
		"missing-box", "skipped", "helper not installed",
		"ha", "helper out of date (host upgrade ha)",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("Explain lacks %q:\n%s", want, table)
		}
	}
	j := ExplainJSON(passed, rejected, need)
	if len(j.Candidates) != 2 ||
		j.Candidates[0].Verdict != "skipped" || j.Candidates[0].Reason != "helper not installed" ||
		j.Candidates[1].Verdict != "skipped" || j.Candidates[1].Reason != "helper out of date (host upgrade ha)" {
		t.Fatalf("ExplainJSON candidates = %+v", j.Candidates)
	}
}
