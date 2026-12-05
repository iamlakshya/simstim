package client

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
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
			Host:  Host{Name: "drift-mem-overflow", Trusted: true, Prepared: &HostPrepared{Arch: "amd64", MemTotal: 8 * gib, Level: "microvm"}},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemTotal: (8 * gib) + (1 << 57), Room: 16 * gib, DiskFree: 20 * gib},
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
	for _, name := range []string{"outside-pool", "shared-e2b", "gpu-mandatory", "draining", "untrusted", "process-only", "gvisor-only", "low-room", "low-disk", "at-cap", "drift-mem", "drift-mem-overflow", "drift-level", "offline"} {
		if _, found := gotRej[name]; !found {
			t.Errorf("expected %q to be rejected", name)
		}
	}
	if gotRej["drift-mem"].Warning == "" || gotRej["drift-mem-overflow"].Warning == "" || gotRej["drift-level"].Warning == "" {
		t.Errorf("expected warnings on prepared drift: mem=%q overflow=%q level=%q", gotRej["drift-mem"].Warning, gotRej["drift-mem-overflow"].Warning, gotRej["drift-level"].Warning)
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

	// Explicit --need arch=<arch> fails closed when Facts.Arch is empty.
	archNeed := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM, Arch: "arm64"}
	archOK, archRej := Filter([]Candidate{{
		Host:  Host{Name: "arch-unknown", Trusted: true},
		Wake:  WakeClassAwake,
		Facts: &api.HostFacts{Arch: "", Level: "microvm", Room: 16 * gib, DiskFree: 20 * gib},
	}}, archNeed, PlaceRequest{Settings: s, Need: archNeed, Now: now}, nil)
	if len(archOK) != 0 || len(archRej) != 1 || archRej[0].Reason != "arch unknown, need arm64" {
		t.Fatalf("unknown arch filter = (ok=%+v rej=%+v), want arch unknown rejection", archOK, archRej)
	}

	// runtime-missing scoped to gvisor unlocks a gvisor request (NeedsRuntime=true)
	// but must NOT bypass the wall-level check for a microvm request.
	gvRT := Candidate{
		Host: Host{Name: "gvisor-rt-missing", Trusted: true},
		Wake: WakeClassAwake,
		Facts: &api.HostFacts{
			Arch: "amd64", Level: "process", Room: 16 * gib, DiskFree: 20 * gib,
			Health: []api.Health{{ID: "runtime-missing", Severity: api.HealthBlocksNew, Level: api.LevelGVisor, Text: "missing runsc"}},
		},
	}
	okGV, rejGV := Filter([]Candidate{gvRT}, gvisorNeed, PlaceRequest{Settings: s, Need: gvisorNeed, Now: now}, nil)
	if len(okGV) != 1 || !okGV[0].NeedsRuntime || len(rejGV) != 0 {
		t.Fatalf("gvisor runtime-missing under gvisor need = (ok=%+v rej=%+v), want pass with NeedsRuntime=true", okGV, rejGV)
	}
	vmNeed := api.Need{Memory: 4 * gib, MinLevel: api.LevelMicroVM}
	okVM, rejVM := Filter([]Candidate{gvRT}, vmNeed, PlaceRequest{Settings: s, Need: vmNeed, Now: now}, nil)
	if len(okVM) != 0 || len(rejVM) != 1 {
		t.Fatalf("gvisor runtime-missing under microvm need = (ok=%+v rej=%+v), want rejection", okVM, rejVM)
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

	// Per-host memory = "auto" overrides a larger global [sandbox] memory with
	// the agent's default instead of retaining the global size.
	sGlobal := DefaultSettings()
	sGlobal.Sandbox.Memory = "16G"
	autoReq, err := BuildPlaceRequest(PlaceRequestOptions{
		Settings: sGlobal,
		WallFlag: api.LevelGVisor,
		Agent:    "claude",
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest: %v", err)
	}
	autoReq.Now = now
	if autoReq.Need.Memory != 16*gib {
		t.Fatalf("global base memory = %d, want 16 GiB", autoReq.Need.Memory)
	}
	smallAuto := Candidate{
		Host:  Host{Name: "small-auto", Sandbox: &HostSandbox{Memory: "auto"}},
		Wake:  WakeClassAwake,
		Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 8 * gib, DiskFree: 40 * gib},
	}
	okAuto, rejAuto := Filter([]Candidate{smallAuto}, autoReq.Need, autoReq, nil)
	if len(okAuto) != 1 || len(rejAuto) != 0 {
		t.Fatalf("host memory=auto filter = (ok=%+v rej=%+v), want pass", okAuto, rejAuto)
	}
	if okAuto[0].Need.Memory != 4*gib {
		t.Fatalf("host memory=auto Need.Memory = %d, want 4 GiB agent default", okAuto[0].Need.Memory)
	}
	// When --memory is explicitly pinned on the CLI, host memory = "auto" must not override it.
	autoReq.MemoryPinned = true
	okPinned, rejPinned := Filter([]Candidate{smallAuto}, autoReq.Need, autoReq, nil)
	if len(okPinned) != 0 || len(rejPinned) != 1 || rejPinned[0].Need.Memory != 16*gib {
		t.Fatalf("pinned memory filter = (ok=%+v rej=%+v), want rejected at 16 GiB", okPinned, rejPinned)
	}

	// Unset/auto size on a 4 GB host (MemForSessions < 4 GiB) caps each candidate's
	// need at its session ceiling for that wall without shrinking to remaining room
	// or shrinking explicit --memory sizes.
	const smallCeiling int64 = 2841 << 20
	unsetReq, err := BuildPlaceRequest(PlaceRequestOptions{
		Settings: DefaultSettings(),
		WallFlag: api.LevelGVisor,
		Agent:    "shell",
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest(unset): %v", err)
	}
	unsetReq.Now = now
	smallCands := []Candidate{
		{
			Host:  Host{Name: "small-gv-empty"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", MemForSessions: smallCeiling, Room: smallCeiling, DiskFree: 40 * gib},
		},
		{
			Host:  Host{Name: "small-vm-empty"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", MemForSessions: smallCeiling, Room: smallCeiling, DiskFree: 40 * gib},
		},
		{
			Host:  Host{Name: "small-gv-busy"},
			Wake:  WakeClassAwake,
			Facts: &api.HostFacts{Arch: "amd64", Level: "gvisor", MemForSessions: smallCeiling, Room: 1 * gib, DiskFree: 40 * gib},
		},
	}
	okSmall, rejSmall := Filter(smallCands, unsetReq.Need, unsetReq, nil)
	if len(okSmall) != 2 || len(rejSmall) != 1 || rejSmall[0].Host.Name != "small-gv-busy" {
		t.Fatalf("small host unset filter = (ok=%+v rej=%+v), want 2 empty pass and busy rejected", okSmall, rejSmall)
	}
	if okSmall[0].Need.Memory != smallCeiling {
		t.Errorf("small-gv-empty Need.Memory = %d, want %d", okSmall[0].Need.Memory, smallCeiling)
	}
	if wantVM := sandbox.MaxGuestMemoryForRoom(smallCeiling, true); okSmall[1].Need.Memory != wantVM {
		t.Errorf("small-vm-empty Need.Memory = %d, want %d", okSmall[1].Need.Memory, wantVM)
	}

	explicitReq, err := BuildPlaceRequest(PlaceRequestOptions{
		Settings:  DefaultSettings(),
		WallFlag:  api.LevelGVisor,
		Agent:     "shell",
		Memory:    4 * gib,
		HasMemory: true,
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest(explicit 4G): %v", err)
	}
	explicitReq.Now = now
	okExp, rejExp := Filter(smallCands[:2], explicitReq.Need, explicitReq, nil)
	if len(okExp) != 0 || len(rejExp) != 2 {
		t.Fatalf("explicit 4G on small hosts = (ok=%+v rej=%+v), want both rejected", okExp, rejExp)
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

func TestRankPreferDuplicatesPreservePreferenceOrder(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	need := api.Need{Memory: 4 * gib, MinLevel: "microvm"}
	s := DefaultSettings()
	s.Placement.Prefer = []string{"alpha", "alpha", "alpha", "beta"}

	ranked := Rank([]Candidate{
		{Host: Host{Name: "unlisted"}, Wake: WakeClassAwake, RTT: 20 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 64 * gib},
		{Host: Host{Name: "beta"}, Wake: WakeClassAwake, RTT: 20 * time.Millisecond, Facts: &api.HostFacts{Level: "microvm"}, EffectiveRoom: 8 * gib},
	}, s, need, nil, now)
	if len(ranked) != 2 || ranked[0].Host.Name != "beta" || ranked[1].Host.Name != "unlisted" {
		t.Fatalf("Rank with duplicate prefer = [%s, %s], want [beta, unlisted]", ranked[0].Host.Name, ranked[1].Host.Name)
	}
	if !strings.Contains(ranked[1].Reason, "preference") {
		t.Fatalf("unlisted runner-up reason = %q, want preference reason", ranked[1].Reason)
	}
}

func TestLabelsNeverAffectPlacementOrGrants(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	plainHosts := []Host{
		{Name: "alpha", SSH: "alpha", Trusted: true},
		{Name: "beta", SSH: "beta", Trusted: true},
	}
	labelledHosts := []Host{
		{Name: "alpha", SSH: "alpha", Trusted: true, Labels: map[string]string{"location": "annex", "env": "prod", "gpu": "yes"}},
		{Name: "beta", SSH: "beta", Trusted: true, Labels: map[string]string{"location": "homelab", "team": "core"}},
	}

	r1, err := ResolveHost(ResolveHostOptions{Hosts: plainHosts, HostsLoaded: true, Default: "beta", EnvSet: true})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ResolveHost(ResolveHostOptions{Hosts: labelledHosts, HostsLoaded: true, Default: "beta", EnvSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if r1.Host.Name != r2.Host.Name || r1.Source != r2.Source {
		t.Fatalf("ResolveHost differed with labels: %+v vs %+v", r1, r2)
	}

	facts := map[string]FactsResult{
		"alpha": {Host: plainHosts[0], Awake: true, RTT: 5 * time.Millisecond, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 8 << 30, DiskFree: 40 << 30}},
		"beta":  {Host: plainHosts[1], Awake: true, RTT: 20 * time.Millisecond, Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelMicroVM, Room: 16 << 30, DiskFree: 40 << 30}},
	}
	need := api.Need{Memory: 2 << 30, MinLevel: api.LevelMicroVM}
	req := PlaceRequest{Settings: DefaultSettings(), Need: need, Now: now}

	ok1, rej1 := Filter(BuildCandidates(plainHosts, facts), need, req, nil)
	ok2, rej2 := Filter(BuildCandidates(labelledHosts, facts), need, req, nil)
	rank1 := Rank(ok1, req.Settings, need, nil, now)
	rank2 := Rank(ok2, req.Settings, need, nil, now)
	if len(rej1) != len(rej2) || len(rank1) != len(rank2) || rank1[0].Host.Name != rank2[0].Host.Name {
		t.Fatalf("Filter/Rank differed with labels: (%d,%v) vs (%d,%v)", len(rej1), rank1, len(rej2), rank2)
	}

	s := Settings{
		Secrets: map[string]any{
			"ACME_GITHUB_TOKEN": map[string]any{"run": "echo tok", "on_hosts": []any{"alpha"}},
		},
	}
	if err1, err2 := CheckSecretGrant(s, plainHosts[0], []string{"ACME_GITHUB_TOKEN"}), CheckSecretGrant(s, labelledHosts[0], []string{"ACME_GITHUB_TOKEN"}); (err1 != nil) != (err2 != nil) {
		t.Fatalf("CheckSecretGrant(alpha) differed: %v vs %v", err1, err2)
	}
	err1 := CheckSecretGrant(s, plainHosts[1], []string{"ACME_GITHUB_TOKEN"})
	err2 := CheckSecretGrant(s, labelledHosts[1], []string{"ACME_GITHUB_TOKEN"})
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("CheckSecretGrant(beta) differed: %v vs %v", err1, err2)
	}
}
