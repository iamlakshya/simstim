package client

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestEvaluateHostHealthClientItems(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	sha := strings.Repeat("a", 64)
	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{
			{
				Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "amd64",
				Version: "51.1", SHA256: sha, Size: 1024,
				Released: "2025-01-01", EOL: "2026-01-01",
			},
		},
		Advisories: []api.RuntimeAdvisory{{
			ID: "CVE-2026-9999", Kind: supply.KindVMM, Name: "cloud-hypervisor",
			Before: "51.1", Severity: "high",
		}},
	}
	h := Host{
		Name:      "my-vps",
		SSH:       "dev@my-vps",
		WallFloor: api.LevelMicroVM,
		Prepared:  &HostPrepared{Arch: "amd64", Level: api.LevelMicroVM},
	}
	probe := &api.CapProbe{
		OS:   "linux",
		Arch: "amd64",
		Walls: []api.WallProbe{
			{Driver: "bwrap", Level: api.LevelProcess, OK: true},
			{Driver: "cloud-hypervisor", Level: api.LevelMicroVM, OK: false, Reason: "no /dev/kvm"},
		},
	}
	info := &HostInfo{
		Arch:     "amd64",
		HostTime: now.Add(-12 * time.Minute),
		Drain:    &api.DrainResult{Draining: true, Reason: "reboot"},
		Health: []api.Health{{
			ID: "reboot", Severity: api.HealthWarn, Text: "reboot required",
			Try: "restart <host>",
		}},
	}
	rtStatus := &api.RuntimeStatusResult{Files: map[string]int64{}}
	sessions := []Session{
		{
			ID: "abc12345", Name: "work", State: api.StateWorking, Alive: true,
			Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "50.0"},
		},
		{
			ID: "end99999", Name: "old-ended", State: api.StateExited, Alive: false,
			Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "50.0"},
		},
	}

	got := EvaluateHostHealth(HostHealthInput{
		Host:          h,
		Info:          info,
		Probe:         probe,
		RuntimeStatus: rtStatus,
		Sessions:      sessions,
		Manifest:      manifest,
		Now:           now,
		MacBattery:    true,
		MacSleepOn:    true,
	})
	byID := map[string]api.Health{}
	for _, it := range got {
		byID[it.ID] = it
	}
	wantSev := map[string]string{
		"drain":           api.HealthBlocksNew,
		"level-drift":     api.HealthBlocksNew,
		"runtime-missing": api.HealthBlocksNew,
		"advisory":        api.HealthWarn,
		"clock":           api.HealthWarn,
		"mac-on-battery":  api.HealthWarn,
		"mac-sleep-on":    api.HealthWarn,
		"reboot":          api.HealthWarn,
		"runtime-eol":     api.HealthWarn,
	}
	for id, sev := range wantSev {
		it, ok := byID[id]
		if !ok {
			t.Errorf("missing health item %q; got %+v", id, got)
			continue
		}
		if it.Severity != sev {
			t.Errorf("item %q severity = %q, want %q", id, it.Severity, sev)
		}
		if strings.Contains(it.Try, "<host>") {
			t.Errorf("item %q Try still contains <host>: %q", id, it.Try)
		}
	}
	if byID["level-drift"].Level != api.LevelMicroVM {
		t.Errorf("level-drift Level = %q, want microvm", byID["level-drift"].Level)
	}
	if byID["runtime-missing"].Level != api.LevelMicroVM {
		t.Errorf("runtime-missing Level = %q, want microvm", byID["runtime-missing"].Level)
	}
	if !strings.Contains(byID["advisory"].Text, "work (CVE-2026-9999)") || strings.Contains(byID["advisory"].Text, "old-ended") {
		t.Errorf("advisory text = %q, want only running session work", byID["advisory"].Text)
	}

	// Verify healthy runtime-status clears an inherited runtime-missing row and <=5m clock clears clock.
	staleMissing := api.Health{
		ID:       "runtime-missing",
		Severity: api.HealthBlocksNew,
		Level:    api.LevelMicroVM,
		Text:     "stale missing runtime file",
	}
	okInfo := &HostInfo{Arch: "amd64", HostTime: now.Add(4 * time.Minute), Health: []api.Health{staleMissing}}
	okRT := &api.RuntimeStatusResult{Files: map[string]int64{sha: 1024}}
	okManifest := manifest
	okManifest.Items = []api.RuntimeAsset{{
		Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "amd64",
		Version: "51.1", SHA256: sha, Size: 1024, Released: "2026-09-01", EOL: "2027-09-01",
	}}
	okProbe := &api.CapProbe{
		OS: "linux", Arch: "amd64",
		Walls: []api.WallProbe{{Driver: "cloud-hypervisor", Level: api.LevelMicroVM, OK: true}},
	}
	clean := EvaluateHostHealth(HostHealthInput{
		Host: h, Info: okInfo, Probe: okProbe, RuntimeStatus: okRT, Manifest: okManifest, Now: now,
	})
	if len(clean) != 0 {
		t.Fatalf("clean host health = %+v, want empty", clean)
	}
	// When RuntimeUnknown is true, an inherited runtime-missing row must be preserved.
	keptUnknown := EvaluateHostHealth(HostHealthInput{
		Host: h, Info: okInfo, Probe: okProbe, RuntimeStatus: okRT, RuntimeUnknown: true, Manifest: okManifest, Now: now,
	})
	if len(keptUnknown) != 1 || keptUnknown[0].ID != "runtime-missing" {
		t.Fatalf("RuntimeUnknown=true host health = %+v, want preserved runtime-missing", keptUnknown)
	}
}

func TestSessionRuntimeOutdated(t *testing.T) {
	rm := api.RuntimeManifest{
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{
			{Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "51.1"},
			{Kind: supply.KindKernel, Name: "vmlinux", Version: "6.12.70"},
			{Kind: supply.KindGVisor, Name: "runsc", Version: "20260401.0"},
		},
	}
	cases := []struct {
		name string
		s    Session
		want bool
	}{
		{
			name: "running microvm older runtime label",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.10.01"},
			},
			want: true,
		},
		{
			name: "running microvm older VMM version",
			s: Session{
				State: api.StateIdle, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "v50.0"},
			},
			want: true,
		},
		{
			name: "running microvm older kernel",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "51.1", KernelVersion: "6.12.50"},
			},
			want: true,
		},
		{
			name: "running microvm current runtime",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.11.29", Version: "v51.1", KernelVersion: "6.12.70"},
			},
			want: false,
		},
		{
			name: "running microvm newer VMM version is not outdated",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.12.01", Version: "v55.0", KernelVersion: "6.18.70"},
			},
			want: false,
		},
		{
			name: "running microvm newer runtime label only is not outdated",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.12.01"},
			},
			want: false,
		},
		{
			name: "running gvisor older runsc",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "runsc", Version: "20250101.0"},
			},
			want: true,
		},
		{
			name: "running gvisor newer runsc is not outdated",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "runsc", Version: "20261201.0"},
			},
			want: false,
		},
		{
			name: "running gvisor matching runsc under changed microvm runtime label is not outdated",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "runsc", Runtime: "chv50.0-k6.12.50-gv20260401.0", Version: "20260401.0"},
			},
			want: false,
		},
		{
			name: "ended microvm ignored",
			s: Session{
				State: api.StateExited, Alive: false,
				Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.10.01"},
			},
			want: false,
		},
		{
			name: "process wall ignored",
			s: Session{
				State: api.StateWorking, Alive: true,
				Wall: &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		if got := SessionRuntimeOutdatedWith(tc.s, rm); got != tc.want {
			t.Errorf("%s: SessionRuntimeOutdatedWith = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Composite label fallback when component versions are absent.
	compRM := api.RuntimeManifest{Runtime: "chv55.0-fc1.18.0-k6.18.62-gv20261123.1"}
	gvisorSameGV := Session{
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "runsc", Runtime: "chv54.0-fc1.17.0-k6.18.50-gv20261123.1"},
	}
	if SessionRuntimeOutdatedWith(gvisorSameGV, compRM) {
		t.Error("gvisor with unchanged gv token should not be outdated when only microvm pins changed")
	}
	gvisorOlderGV := Session{
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: api.LevelGVisor, Driver: "runsc", Runtime: "chv55.0-fc1.18.0-k6.18.62-gv20260401.0"},
	}
	if !SessionRuntimeOutdatedWith(gvisorOlderGV, compRM) {
		t.Error("gvisor with older gv token should be outdated")
	}
	microvmNewerComp := Session{
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Runtime: "chv56.0-fc1.19.0-k6.18.70-gv20261123.1"},
	}
	if SessionRuntimeOutdatedWith(microvmNewerComp, compRM) {
		t.Error("microvm with newer composite label should not be outdated")
	}
}

func TestEvaluateHostHealthPreservesAdvisoryWhenSessionsUnknown(t *testing.T) {
	adv := api.Health{
		ID:       "advisory",
		Severity: api.HealthWarn,
		Text:     "running sessions exposed to known advisories: web (CVE-2099-0001)",
		Try:      "end the exposed sessions when idle and start new ones",
	}
	info := &HostInfo{Health: []api.Health{adv}}
	kept := EvaluateHostHealth(HostHealthInput{
		Host:            Host{Name: "box"},
		Info:            info,
		SessionsUnknown: true,
		Now:             time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	})
	found := false
	for _, h := range kept {
		if h.ID == "advisory" {
			found = true
		}
	}
	if !found {
		t.Fatalf("EvaluateHostHealth(SessionsUnknown=true) dropped advisory: %+v", kept)
	}

	cleared := EvaluateHostHealth(HostHealthInput{
		Host:            Host{Name: "box"},
		Info:            info,
		SessionsUnknown: false,
		Now:             time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	})
	for _, h := range cleared {
		if h.ID == "advisory" {
			t.Fatalf("EvaluateHostHealth(SessionsUnknown=false, Sessions=nil) kept stale advisory: %+v", cleared)
		}
	}

	// Verify Store-scoped health cache isolation.
	stA := NewStore(Roots{CacheDir: filepath.Join(t.TempDir(), "a")})
	stB := NewStore(Roots{CacheDir: filepath.Join(t.TempDir(), "b")})
	stA.SaveHostHealth("box", nil, []api.Health{adv})
	if got := stA.LoadHealthCache()["box"].Health; len(got) != 1 || got[0].ID != "advisory" {
		t.Fatalf("stA health cache = %+v, want advisory", got)
	}
	if got := stB.LoadHealthCache()["box"].Health; len(got) != 0 {
		t.Fatalf("stB health cache leaked from stA: %+v", got)
	}
}

func TestEvaluateHostHealthClockSkewUsesInfoObservedAt(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	info := &HostInfo{HostTime: t0.Add(30 * time.Second)}

	// Re-evaluating the same doctor snapshot 10 minutes later must compare
	// HostTime against InfoObservedAt (t0), not against Now (t0+10m).
	got := EvaluateHostHealth(HostHealthInput{
		Host:           Host{Name: "box"},
		Info:           info,
		Now:            t0.Add(10 * time.Minute),
		InfoObservedAt: t0,
	})
	for _, h := range got {
		if h.ID == "clock" {
			t.Fatalf("snapshot age falsely reported as clock skew: %+v", h)
		}
	}

	// Genuine skew at observation time still warns.
	skewed := EvaluateHostHealth(HostHealthInput{
		Host:           Host{Name: "box"},
		Info:           &HostInfo{HostTime: t0.Add(-10 * time.Minute)},
		Now:            t0.Add(10 * time.Minute),
		InfoObservedAt: t0,
	})
	foundClock := false
	for _, h := range skewed {
		if h.ID == "clock" {
			foundClock = true
		}
	}
	if !foundClock {
		t.Fatalf("expected clock skew warning when HostTime differed at InfoObservedAt: %+v", skewed)
	}
}
