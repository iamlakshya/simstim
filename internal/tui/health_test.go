package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestLauncherShowsHostDrainHealthAndOutdatedSession(t *testing.T) {
	restore := client.OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Runtime: "2026.11.29",
			Items:   []api.RuntimeAsset{{Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "51.1"}},
		}
	})
	defer restore()

	be := labBackend()
	m := New(context.Background(), be, Options{})
	hc := m.hostByName("atlas-dev")
	if hc == nil {
		t.Fatal("atlas-dev host missing in labBackend")
	}
	hc.status = stOnline
	hc.loaded = true
	hc.sessions = []client.Session{{
		ID: "abcd2345", Name: "work", Agent: "shell", Cwd: "/work",
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Runtime: "2026.10.01", Version: "50.0"},
	}}
	m.onDoctor(doctorMsg{
		name: "atlas-dev",
		gen:  hc.gen,
		info: client.HostInfo{
			Distro: "Ubuntu",
			CPUs:   4,
			Drain:  &api.DrainResult{Draining: true, Reason: "reboot"},
			Health: []api.Health{{
				ID: "drain", Severity: api.HealthBlocksNew, Text: "draining (reboot)",
			}},
		},
	})

	row := ansi.Strip(m.hostRow(hc, 1, false, 120, 10, 6))
	if !strings.Contains(row, "draining (reboot)") {
		t.Errorf("hostRow lacks draining badge:\n%s", row)
	}
	det := ansi.Strip(m.hostDetail(hc, 120))
	if !strings.Contains(det, "draining (reboot)") {
		t.Errorf("hostDetail lacks draining summary:\n%s", det)
	}
	notes := sessionDetailNotes(hc.sessions[0])
	if !strings.Contains(notes, "outdated") {
		t.Errorf("sessionDetailNotes = %q, want outdated", notes)
	}
}

func TestLauncherOnSessionsRefreshesAdvisoryHealth(t *testing.T) {
	restore := client.OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Runtime: "2026.11.29",
			Advisories: []api.RuntimeAdvisory{{
				ID: "CVE-2026-9999", Kind: supply.KindVMM, Name: "cloud-hypervisor",
				Before: "51.1", Severity: "high",
			}},
		}
	})
	defer restore()

	be := labBackend()
	m := New(context.Background(), be, Options{})
	hc := m.hostByName("atlas-dev")
	if hc == nil {
		t.Fatal("atlas-dev host missing in labBackend")
	}
	hc.status = stOnline
	// Doctor arrives before sessions: no advisory yet.
	m.onDoctor(doctorMsg{name: "atlas-dev", gen: hc.gen, info: client.HostInfo{Distro: "Ubuntu", CPUs: 4}})
	for _, it := range hc.info.Health {
		if it.ID == "advisory" {
			t.Fatalf("unexpected advisory before sessions arrived: %+v", hc.info.Health)
		}
	}

	// Sessions arrive with an exposed running session -> advisory appears.
	m.onSessions(sessionsMsg{
		name: "atlas-dev",
		gen:  hc.gen,
		list: []client.Session{{
			ID: "abcd2345", Name: "exposed-vm", Agent: "shell", Cwd: "/work",
			State: api.StateWorking, Alive: true,
			Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "50.0"},
		}},
	})
	foundAdv := false
	for _, it := range hc.info.Health {
		if it.ID == "advisory" {
			foundAdv = true
		}
	}
	if !foundAdv {
		t.Fatalf("onSessions did not add advisory health item: %+v", hc.info.Health)
	}

	// Session exits -> advisory clears on next session refresh.
	m.onSessions(sessionsMsg{
		name: "atlas-dev",
		gen:  hc.gen,
		list: []client.Session{{
			ID: "abcd2345", Name: "exposed-vm", Agent: "shell", Cwd: "/work",
			State: api.StateExited, Alive: false,
			Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "cloud-hypervisor", Version: "50.0"},
		}},
	})
	for _, it := range hc.info.Health {
		if it.ID == "advisory" {
			t.Fatalf("stale advisory remained after session exited: %+v", hc.info.Health)
		}
	}
}
