package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestLSAndShowMarkExposedSessions(t *testing.T) {
	restore := client.OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Release: "0.6.0",
			Runtime: "2026.11.0",
			Advisories: []api.RuntimeAdvisory{
				{ID: "GHSA-f47p-p25q-83rh", Kind: supply.KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "high"},
				{ID: "GHSA-vt-test", Kind: supply.KindTerminal, Name: supply.TerminalLibraryName(), Before: "0.6.1", Severity: "high"},
			},
		}
	})
	defer restore()

	now := time.Now().UTC()
	exposedVMM := client.Session{
		ID:          "abcd2345",
		Name:        "old-vm",
		Agent:       "claude",
		Cwd:         "/work/app",
		State:       api.StateWorking,
		CreatedAt:   now,
		Since:       now,
		HostVersion: "0.6.1",
		Wall:        &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Version: "51.1"},
	}
	exposedTerm := client.Session{
		ID:          "bcde2345",
		Name:        "old-vt",
		Agent:       "codex",
		Cwd:         "/work/app",
		State:       api.StateIdle,
		CreatedAt:   now,
		Since:       now,
		HostVersion: "0.6.0-1a2b3c4d",
	}
	cleanSess := client.Session{
		ID:          "cdef3456",
		Name:        "fresh",
		Agent:       "claude",
		Cwd:         "/work/app",
		State:       api.StateIdle,
		CreatedAt:   now,
		Since:       now,
		HostVersion: "0.6.1",
		Wall:        &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Version: "55.0"},
	}

	out, _ := captureOutput(t, func() {
		printSessions([]hostSessions{{Host: "box", Sessions: []client.Session{exposedVMM, exposedTerm, cleanSess}}})
	})
	if !strings.Contains(out, "old-vm") || !strings.Contains(out, "exposed (GHSA-f47p-p25q-83rh)") {
		t.Errorf("ls output missing exposed VMM mark:\n%s", out)
	}
	if !strings.Contains(out, "old-vt") || !strings.Contains(out, "exposed (GHSA-vt-test)") {
		t.Errorf("ls output missing exposed terminal mark:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "fresh") && strings.Contains(line, "exposed") {
			t.Errorf("clean session was marked exposed: %q", line)
		}
	}

	desc := describeSession("box", exposedVMM)
	if !strings.Contains(desc, "Advisory") || !strings.Contains(desc, "exposed (GHSA-f47p-p25q-83rh)") || !strings.Contains(desc, "start a new one") {
		t.Errorf("show output missing advisory line:\n%s", desc)
	}
}

func TestHostDoctorShowsRuntimePinAges(t *testing.T) {
	newTestHost(t)

	out, hints, err := runApart(t, "host", "doctor", "box")
	if err != nil {
		t.Fatalf("host doctor: %v\nstderr:\n%s", err, hints)
	}
	for _, want := range []string{"runtime pin", "cloud-hypervisor 55.0:", "fixes until 2027-02-11", "firecracker 1.18.0:", "guest 6.18.62:", "runsc release-20261123.1:"} {
		if !strings.Contains(out, want) {
			t.Errorf("host doctor output missing %q:\n%s", want, out)
		}
	}

	raw := okJSON(t, "host", "doctor", "box", "--json")
	checkJSON(t, "host doctor box --json", raw, false)
	var d client.HostInfo
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	pinCount := 0
	for _, c := range d.Checks {
		if c.Name == "runtime pin" {
			pinCount++
		}
	}
	if pinCount < 4 {
		t.Fatalf("host doctor --json runtime pin check count = %d, want >= 4", pinCount)
	}
}
