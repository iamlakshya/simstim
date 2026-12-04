package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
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

	// Verify healthy runtime-status clears runtime-missing and <=5m clock clears clock.
	okInfo := &HostInfo{Arch: "amd64", HostTime: now.Add(4 * time.Minute)}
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

func TestUpgradeRuntimeOnUseOwnAndSharedHosts(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	payload := []byte("fake-vmm-binary-v51.1")
	hexSHA := runtimeTestSHA(payload)
	oldPayload := []byte("older-client-vmm-v50.0")
	oldSHA := runtimeTestSHA(oldPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64",
			Version: "51.1", URL: srv.URL + "/ch", SHA256: hexSHA, Size: int64(len(payload)),
		}},
	}

	t.Run("own host upgrades silently and keeps older runtime files alongside", func(t *testing.T) {
		conn, tr := dialLocalBridge(t)
		// Seed an older client's runtime file to prove upgrades keep it intact.
		if err := paths.EnsurePrivateDir(paths.ArtefactsSHA256Dir()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.ArtefactFile(oldSHA), oldPayload, 0o600); err != nil {
			t.Fatal(err)
		}

		h := Host{Name: "ownbox", Prepared: &HostPrepared{Arch: "arm64"}}
		var out bytes.Buffer
		confirmCalled := false
		res, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Out:       &out,
			Confirm: func([]api.RuntimeAsset) (bool, error) {
				confirmCalled = true
				return true, nil
			},
			EnsureOptions: EnsureRuntimeOptions{
				Mode:       api.ImagesFetchLaptop,
				Transport:  tr,
				HTTPClient: srv.Client(),
				CacheDir:   t.TempDir(),
			},
		})
		if err != nil {
			t.Fatalf("UpgradeRuntimeOnUse(own): %v", err)
		}
		if confirmCalled {
			t.Fatal("own host should not call Confirm")
		}
		if !res.Upgraded || res.MissingBefore != 1 {
			t.Fatalf("res = %+v, want Upgraded=true MissingBefore=1", res)
		}
		if !strings.Contains(out.String(), "Updating runtime on ownbox (1 file)") {
			t.Fatalf("progress output = %q", out.String())
		}
		if _, err := os.Stat(paths.ArtefactFile(oldSHA)); err != nil {
			t.Fatalf("older client's runtime file was removed: %v", err)
		}
		if _, err := os.Stat(paths.ArtefactFile(hexSHA)); err != nil {
			t.Fatalf("new runtime file was not installed: %v", err)
		}
		// Second call is a fast no-op.
		out.Reset()
		res2, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Out:       &out,
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		if err != nil || res2.Upgraded || !res2.Checked || out.Len() != 0 {
			t.Fatalf("second UpgradeRuntimeOnUse = %+v, err=%v, out=%q", res2, err, out.String())
		}
	})

	t.Run("shared host requires confirmation and fails when non-interactive", func(t *testing.T) {
		conn, tr := dialLocalBridge(t)
		h := Host{
			Name:     "e2bbox",
			Machine:  &Machine{Provider: "e2b", ID: "sbx-1"},
			Prepared: &HostPrepared{Arch: "arm64"},
		}

		// Non-interactive (nil Confirm) -> needs_answer / KindNeedsAnswer.
		_, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "needs_answer" || ue.Kind != KindNeedsAnswer {
			t.Fatalf("shared host nil confirm = %v, want needs_answer KindNeedsAnswer", err)
		}

		// Declined Confirm -> cancelled.
		_, err = UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Confirm:   func([]api.RuntimeAsset) (bool, error) { return false, nil },
		})
		if !errors.As(err, &ue) || ue.Kind != KindCancelled {
			t.Fatalf("shared host declined = %v, want KindCancelled", err)
		}

		// Accepted Confirm -> installs.
		res, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
			Host:      h,
			WallLevel: api.LevelMicroVM,
			Manifest:  manifest,
			Confirm:   func([]api.RuntimeAsset) (bool, error) { return true, nil },
			EnsureOptions: EnsureRuntimeOptions{
				Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
			},
		})
		if err != nil || !res.Upgraded {
			t.Fatalf("shared host accepted = %+v, err=%v", res, err)
		}
	})
}

func TestHealthCacheAndSummary(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", filepath.Join(t.TempDir(), "cache"))
	UpdateCachedHostDrain("box", api.DrainResult{Draining: true, Reason: "reboot"})
	cache := LoadHealthCache()
	if cache["box"].Draining != "reboot" {
		t.Fatalf("cached drain = %+v", cache["box"])
	}
	if sum := FormatHealthSummary(cache["box"].Health); !strings.Contains(sum, "draining (reboot)") {
		t.Fatalf("FormatHealthSummary = %q", sum)
	}
	UpdateCachedHostDrain("box", api.DrainResult{Draining: false})
	cache = LoadHealthCache()
	if cache["box"].Draining != "" || len(cache["box"].Health) != 0 {
		t.Fatalf("after undrain cache = %+v", cache["box"])
	}

	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			SaveHostHealth(fmt.Sprintf("host-%02d", i), &api.DrainResult{Draining: true, Reason: "maint"}, nil)
		}(i)
	}
	wg.Wait()
	cache = LoadHealthCache()
	for i := range n {
		name := fmt.Sprintf("host-%02d", i)
		if cache[name].Draining != "maint" {
			t.Fatalf("concurrent SaveHostHealth lost %s: %+v", name, cache[name])
		}
	}
}

func TestUpgradeRuntimeOnUsePartialWallsPreserveBothAcrossPrune(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	vmmPayload := []byte("fake-vmm-v55")
	gvPayload := []byte("fake-runsc-20261123")
	vmmSHA := runtimeTestSHA(vmmPayload)
	gvSHA := runtimeTestSHA(gvPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ch":
			_, _ = w.Write(vmmPayload)
		case "/runsc":
			_, _ = w.Write(gvPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	const fullLabel = "chv55.0-gv20261123.1"
	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: fullLabel,
		Items: []api.RuntimeAsset{
			{Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64", Version: "55.0", URL: srv.URL + "/ch", SHA256: vmmSHA, Size: int64(len(vmmPayload))},
			{Kind: supply.KindGVisor, Name: "runsc", Arch: "arm64", Version: "20261123.1", URL: srv.URL + "/runsc", SHA256: gvSHA, Size: int64(len(gvPayload))},
		},
	}

	conn, tr := dialLocalBridge(t)
	h := Host{Name: "ownbox", Prepared: &HostPrepared{Arch: "arm64"}}
	cacheDir := t.TempDir()

	// 1. Partial upgrade for microvm on fresh host: installs VMM, uses wall-scoped
	// label (does not prematurely claim fullLabel before runsc is present).
	res1, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelMicroVM,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: cacheDir,
		},
	})
	if err != nil || !res1.Upgraded {
		t.Fatalf("microvm upgrade = %+v, err=%v", res1, err)
	}
	st1, err := conn.RuntimeStatus(context.Background())
	if err != nil {
		t.Fatalf("RuntimeStatus after microvm: %v", err)
	}
	if slices.Contains(st1.Runtimes, fullLabel) {
		t.Fatalf("Runtimes prematurely listed full label %q before gvisor installed: %v", fullLabel, st1.Runtimes)
	}

	// 2. Partial upgrade for gvisor: now both walls' files are present, so the
	// full label receipt records BOTH digests.
	res2, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelGVisor,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: cacheDir,
		},
	})
	if err != nil || !res2.Upgraded {
		t.Fatalf("gvisor upgrade = %+v, err=%v", res2, err)
	}
	st2, err := conn.RuntimeStatus(context.Background())
	if err != nil {
		t.Fatalf("RuntimeStatus after gvisor: %v", err)
	}
	if !slices.Contains(st2.Runtimes, fullLabel) {
		t.Fatalf("Runtimes missing full label %q after both walls installed: %v", fullLabel, st2.Runtimes)
	}

	rawLabel, err := os.ReadFile(paths.RuntimeLabelFile(fullLabel))
	if err != nil {
		t.Fatalf("read full label receipt: %v", err)
	}
	var rec api.StoredRuntimeLabel
	if err := json.Unmarshal(rawLabel, &rec); err != nil {
		t.Fatalf("decode full label receipt: %v", err)
	}
	var gotSHAs []string
	for _, it := range rec.Items {
		gotSHAs = append(gotSHAs, it.SHA256)
	}
	if !slices.Contains(gotSHAs, vmmSHA) || !slices.Contains(gotSHAs, gvSHA) {
		t.Fatalf("full label receipt missing a wall digest: got %v, want %s and %s", gotSHAs, vmmSHA, gvSHA)
	}

	// Age both artefacts past pruneGrace and verify PruneRuntime retains both.
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, sha := range []string{vmmSHA, gvSHA} {
		if err := os.Chtimes(paths.ArtefactFile(sha), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	if pruned, err := host.PruneRuntime(context.Background()); err != nil || len(pruned) != 0 {
		t.Fatalf("PruneRuntime after both walls installed = %v, err=%v; want none pruned", pruned, err)
	}
	for _, sha := range []string{vmmSHA, gvSHA} {
		if _, err := os.Stat(paths.ArtefactFile(sha)); err != nil {
			t.Fatalf("artefact %s missing after PruneRuntime: %v", sha[:8], err)
		}
	}
}

func TestUpgradeRuntimeOnUseSkipsDownloadWhenHostDraining(t *testing.T) {
	oldAllow := allowInsecureClientRuntimeURL
	allowInsecureClientRuntimeURL = true
	t.Cleanup(func() { allowInsecureClientRuntimeURL = oldAllow })

	var hits atomic.Int32
	payload := []byte("should-not-download")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	conn, tr := dialLocalBridge(t)
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.DrainFile(), []byte(`{"reason":"reboot","since":"2026-11-29T12:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := api.RuntimeManifest{
		Release: "0.2.0",
		Runtime: "2026.11.29",
		Items: []api.RuntimeAsset{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64",
			Version: "55.0", URL: srv.URL + "/ch", SHA256: runtimeTestSHA(payload), Size: int64(len(payload)),
		}},
	}
	h := Host{Name: "drainbox", Prepared: &HostPrepared{Arch: "arm64"}}
	_, err := UpgradeRuntimeOnUse(context.Background(), conn, UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: api.LevelMicroVM,
		Manifest:  manifest,
		EnsureOptions: EnsureRuntimeOptions{
			Mode: api.ImagesFetchLaptop, Transport: tr, HTTPClient: srv.Client(), CacheDir: t.TempDir(),
		},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "draining" || !strings.Contains(ue.Msg, "drainbox is draining (reboot)") {
		t.Fatalf("UpgradeRuntimeOnUse while draining = %v, want draining error", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("downloaded %d file(s) despite host draining", hits.Load())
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
