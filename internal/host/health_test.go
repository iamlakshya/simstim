package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestEvaluateHealthFixtures(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	t.Run("healthy baseline returns empty", func(t *testing.T) {
		got := EvaluateHealth(HealthInput{
			Now:          now,
			DiskAvail:    50 << 30,
			DiskTotal:    100 << 30,
			LargestImage: 4 << 30,
			MemPSI:       2.5,
			SystemdUser:  true,
			LingerOn:     true,
			RuntimePins: []supply.RuntimePinAge{{
				Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "51.1",
				Released: "2026-09-01", EOL: "2027-09-01",
			}},
		})
		if len(got) != 0 {
			t.Fatalf("healthy baseline = %+v, want empty", got)
		}
	})

	t.Run("all host health items with severities and ordering", func(t *testing.T) {
		got := EvaluateHealth(HealthInput{
			Now:            now,
			Drain:          &DrainMark{Reason: "kernel update", Since: now.Add(-10 * time.Minute)},
			RebootRequired: true,
			DiskAvail:      3 << 30,
			DiskTotal:      100 << 30,
			LargestImage:   4 << 30, // avail < 1x largest => blocks_new
			MemPSI:         12.4,
			RecentVMCrashes: []VMCrashRecord{
				{SessionID: "abc12345", Name: "vm-a", Since: now.Add(-2 * time.Hour), Reason: "vmm exited"},
				{SessionID: "old99999", Name: "vm-old", Since: now.Add(-26 * time.Hour), Reason: "old crash"},
			},
			SystemdUser: true,
			LingerOn:    false,
			RuntimePins: []supply.RuntimePinAge{{
				Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "49.0",
				Released: "2025-01-01", EOL: "2026-01-01",
			}},
		})
		wantOrder := []struct {
			id       string
			severity string
		}{
			{"disk-low", api.HealthBlocksNew},
			{"drain", api.HealthBlocksNew},
			{"linger", api.HealthWarn},
			{"memory-pressure", api.HealthWarn},
			{"reboot", api.HealthWarn},
			{"runtime-eol", api.HealthWarn},
			{"vm-crashed", api.HealthWarn},
		}
		if len(got) != len(wantOrder) {
			t.Fatalf("got %d items (%+v), want %d", len(got), got, len(wantOrder))
		}
		for i, w := range wantOrder {
			if got[i].ID != w.id || got[i].Severity != w.severity {
				t.Errorf("item[%d] = {%s, %s}, want {%s, %s}", i, got[i].ID, got[i].Severity, w.id, w.severity)
			}
			if got[i].Text == "" || got[i].Try == "" {
				t.Errorf("item[%d] (%s) missing text or try: %+v", i, got[i].ID, got[i])
			}
		}
		if !strings.Contains(got[1].Text, "kernel update") || !strings.Contains(got[1].Try, "drain=off") {
			t.Errorf("drain item = %+v", got[1])
		}
		if !strings.Contains(got[6].Text, "vm-a") || strings.Contains(got[6].Text, "vm-old") {
			t.Errorf("vm-crashed item = %+v, want only recent vm-a", got[6])
		}
	})

	t.Run("disk-low thresholds", func(t *testing.T) {
		// < 2x largest image (>= 1x) => warn
		warnImg := EvaluateHealth(HealthInput{Now: now, DiskAvail: 6 << 30, DiskTotal: 100 << 30, LargestImage: 4 << 30})
		if len(warnImg) != 1 || warnImg[0].ID != "disk-low" || warnImg[0].Severity != api.HealthWarn {
			t.Fatalf("<2x image = %+v, want warn disk-low", warnImg)
		}
		// < 10% total (no image) => warn
		warnPct := EvaluateHealth(HealthInput{Now: now, DiskAvail: 9 << 30, DiskTotal: 100 << 30})
		if len(warnPct) != 1 || warnPct[0].ID != "disk-low" || warnPct[0].Severity != api.HealthWarn {
			t.Fatalf("<10%% disk = %+v, want warn disk-low", warnPct)
		}
		// Exact 10% free => ok
		okPct := EvaluateHealth(HealthInput{Now: now, DiskAvail: 10 << 30, DiskTotal: 100 << 30})
		if len(okPct) != 0 {
			t.Fatalf("10%% disk = %+v, want ok", okPct)
		}
	})

	t.Run("purge drain reason", func(t *testing.T) {
		got := EvaluateHealth(HealthInput{Now: now, Drain: &DrainMark{Reason: DrainReasonPurge, Since: now}})
		if len(got) != 1 || got[0].ID != "drain" || got[0].Severity != api.HealthBlocksNew || !strings.Contains(got[0].Text, "purged") {
			t.Fatalf("purge drain = %+v", got)
		}
	})
}

func TestCollectHealthWithFakeHostFiles(t *testing.T) {
	outsideSessionForTest(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	oldNow := healthNow
	healthNow = func() time.Time { return now }
	t.Cleanup(func() { healthNow = oldNow })

	rebootFile := filepath.Join(home, "reboot-required")
	if err := os.WriteFile(rebootFile, []byte("*** System restart required ***\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldReboot := rebootRequiredPath
	rebootRequiredPath = rebootFile
	t.Cleanup(func() { rebootRequiredPath = oldReboot })

	fakeProc := filepath.Join(home, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "pressure"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "pressure", "memory"),
		[]byte("some avg10=14.25 avg60=8.00 avg300=2.00 total=100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = oldProc })

	oldDisk := healthDiskUsage
	healthDiskUsage = func(string) (int64, int64, bool) { return 5 << 30, 100 << 30, true }
	t.Cleanup(func() { healthDiskUsage = oldDisk })

	if _, err := SetDrain(true, "reboot"); err != nil {
		t.Fatalf("SetDrain: %v", err)
	}

	// Write one recent microvm VMM crash alongside OOM, guest exit, and OSC status
	// errors (only trusted sandbox/VMM crashes should trigger vm-crashed).
	exitOne := 1
	for _, m := range []*Manifest{
		{
			Schema: 1, ID: "vm222222", Name: "crashed-vm",
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
			Status: Status{State: StateErrored, Since: now.Add(-1 * time.Hour), Source: "sandbox", Reason: "vmm died"},
		},
		{
			Schema: 1, ID: "vm333333", Name: "oom-vm",
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
			Status: Status{State: StateErrored, Since: now.Add(-1 * time.Hour), Reason: "oom"},
		},
		{
			Schema: 1, ID: "vm444444", Name: "guest-exit-vm",
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
			Status: Status{State: StateErrored, Since: now.Add(-1 * time.Hour), Source: "guest", Claimed: true, ExitCode: &exitOne, Reason: "exit 1"},
		},
		{
			Schema: 1, ID: "vm555555", Name: "osc-err-vm",
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
			Status: Status{State: StateErrored, Since: now.Add(-1 * time.Hour), Source: api.SourceOSC133, Claimed: true, Reason: "command exited with code 2"},
		},
	} {
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	items := CollectHealthWith(true, false)
	byID := map[string]api.Health{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for _, wantID := range []string{"drain", "reboot", "disk-low", "memory-pressure", "vm-crashed", "linger"} {
		if _, ok := byID[wantID]; !ok {
			t.Errorf("CollectHealthWith missing %q; got %+v", wantID, items)
		}
	}
	if !strings.Contains(byID["vm-crashed"].Text, "crashed-vm") ||
		strings.Contains(byID["vm-crashed"].Text, "oom-vm") ||
		strings.Contains(byID["vm-crashed"].Text, "guest-exit-vm") ||
		strings.Contains(byID["vm-crashed"].Text, "osc-err-vm") {
		t.Errorf("vm-crashed = %+v, want only crashed-vm", byID["vm-crashed"])
	}
}

func TestRecordRuntimeLabelMergesExistingPresentItemsAcrossPrune(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	if err := paths.EnsurePrivateDir(paths.ArtefactsSHA256Dir()); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsurePrivateDir(paths.ArtefactsRuntimeDir()); err != nil {
		t.Fatal(err)
	}

	vmmBytes := []byte("fake-chv-binary")
	gvBytes := []byte("fake-runsc-binary")
	vmmSHA := strings.Repeat("1", 64)
	gvSHA := strings.Repeat("2", 64)
	if err := os.WriteFile(paths.ArtefactFile(vmmSHA), vmmBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.ArtefactFile(gvSHA), gvBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	vmmItem := api.RuntimeAsset{Kind: supply.KindVMM, Name: "cloud-hypervisor", Arch: "arm64", Version: "55.0", SHA256: vmmSHA, Size: int64(len(vmmBytes))}
	gvItem := api.RuntimeAsset{Kind: supply.KindGVisor, Name: "runsc", Arch: "arm64", Version: "20261123.1", SHA256: gvSHA, Size: int64(len(gvBytes))}

	const label = "chv55.0-gv20261123.1"
	if err := recordRuntimeLabelCtx(context.Background(), label, "0.2.0", nil, []api.RuntimeAsset{vmmItem}); err != nil {
		t.Fatalf("recordRuntimeLabelCtx(vmm): %v", err)
	}
	if err := recordRuntimeLabelCtx(context.Background(), label, "0.2.0", nil, []api.RuntimeAsset{gvItem}); err != nil {
		t.Fatalf("recordRuntimeLabelCtx(gvisor): %v", err)
	}

	// Age both artefacts past pruneGrace and ensure PruneRuntime keeps both.
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, sha := range []string{vmmSHA, gvSHA} {
		if err := os.Chtimes(paths.ArtefactFile(sha), oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := PruneRuntime(context.Background())
	if err != nil {
		t.Fatalf("PruneRuntime: %v", err)
	}
	if len(pruned) != 0 {
		t.Fatalf("PruneRuntime removed kept artefacts: %v", pruned)
	}
	for _, sha := range []string{vmmSHA, gvSHA} {
		if _, err := os.Stat(paths.ArtefactFile(sha)); err != nil {
			t.Fatalf("artefact %s missing after PruneRuntime: %v", sha[:8], err)
		}
	}
}

func TestDiskLowHealthHintsFollowErrorStyle(t *testing.T) {
	cases := [][3]int64{
		{500 << 20, 20 << 30, 1 << 30},
		{1500 << 20, 20 << 30, 1 << 30},
		{500 << 20, 20 << 30, 0},
	}
	for _, c := range cases {
		h, ok := evalDiskLowHealth(c[0], c[1], c[2])
		if !ok {
			t.Fatalf("evalDiskLowHealth(%v) = not ok", c)
		}
		if h.Try == "" || h.Try[0] < 'A' || h.Try[0] > 'Z' || !strings.HasSuffix(h.Try, ".") {
			t.Errorf("disk-low Try = %q, want capitalised sentence ending with '.'", h.Try)
		}
	}
}

func TestHost2FactsIncludesLingerAndHealthHintsPunctuated(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	oldProbe := factsSystemdProbe
	factsSystemdProbe = func() (bool, bool) { return true, false }
	t.Cleanup(func() { factsSystemdProbe = oldProbe })

	f := Facts()
	foundLinger := false
	for _, it := range f.Health {
		if it.ID == "linger" && it.Severity == api.HealthWarn {
			foundLinger = true
		}
	}
	if !foundLinger {
		t.Fatalf("Facts().Health missing linger warning when systemdUser=true linger=false: %+v", f.Health)
	}

	// Check sentence punctuation on health.go prose Try hints.
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	items := EvaluateHealth(HealthInput{
		Now:            now,
		RebootRequired: true,
		MemPSI:         15.0,
		RuntimePins: []supply.RuntimePinAge{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "49.0",
			Released: "2025-01-01", EOL: "2026-01-01",
		}},
	})
	for _, it := range items {
		switch it.ID {
		case "reboot", "memory-pressure", "runtime-eol":
			if it.Try == "" || it.Try[0] < 'A' || it.Try[0] > 'Z' || !strings.HasSuffix(it.Try, ".") {
				t.Errorf("health %s Try = %q, want capitalised sentence ending with full stop", it.ID, it.Try)
			}
			if it.ID == "runtime-eol" && !strings.Contains(it.Try, brand.Name) {
				t.Errorf("runtime-eol Try = %q, want brand name", it.Try)
			}
		}
	}

	// Verify procDirOwnedByUID returns true for our temp dir and false for a different UID.
	d := t.TempDir()
	if !procDirOwnedByUID(d, os.Getuid()) {
		t.Fatal("procDirOwnedByUID returned false for own UID")
	}
	if procDirOwnedByUID(d, os.Getuid()+1) {
		t.Fatal("procDirOwnedByUID returned true for mismatched UID")
	}
}
