package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestLauncherMarksExposedAdvisorySession(t *testing.T) {
	restore := client.OverrideRuntimeManifest(func() api.RuntimeManifest {
		return api.RuntimeManifest{
			Release: "0.6.0",
			Runtime: "2026.11.0",
			Advisories: []api.RuntimeAdvisory{{
				ID:       "GHSA-f47p-p25q-83rh",
				Kind:     supply.KindVMM,
				Name:     "cloud-hypervisor",
				Before:   "51.2",
				Severity: "high",
			}},
		}
	})
	defer restore()

	now := time.Now().UTC()
	h := client.Host{Name: "box", SSH: "box", Trusted: true}
	exposed := client.Session{
		ID:        "abcd2345",
		Name:      "old-vm",
		Agent:     "claude",
		Cwd:       "/work/app",
		State:     api.StateWorking,
		CreatedAt: now,
		Since:     now,
		Wall:      &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Version: "51.1"},
	}
	be := newFakeBackend()
	be.hosts = []client.Host{h}
	be.state["box"] = &fakeHost{sessions: []client.Session{exposed}}
	hs := newHarness(t, be, 120, 40)
	hs.m.openHost(hs.m.hostByName("box"))

	view := ansi.Strip(hs.m.viewLauncher())
	if !strings.Contains(view, "exposed (GHSA-f47p-p25q-83rh)") {
		t.Errorf("launcher view missing exposed advisory note:\n%s", view)
	}
	if !strings.Contains(view, "!") {
		t.Errorf("launcher row missing warning mark for exposed session:\n%s", view)
	}
}
