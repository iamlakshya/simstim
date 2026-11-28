package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/client"
)

// The launcher's host details sheet renders from client.BuildHostDetails,
// matching the fields that `host show` prints on the same fixture (cli-spec 11.2, rule 5).
func TestDetailsSheetUsesSharedHostDetails(t *testing.T) {
	h := client.Host{
		Name:      "box",
		SSH:       "dev@box.example",
		SSHConfig: "/tmp/extra.ssh",
		Trusted:   true,
	}
	info := client.HostInfo{
		Distro:        "Debian GNU/Linux 13",
		OS:            "linux",
		Arch:          "amd64",
		CPUs:          4,
		MemTotal:      8 << 30,
		DiskFree:      20 << 30,
		MemoryMax:     6 << 30,
		Version:       "0.2.0-deadbeef",
		Agents:        map[string]string{"claude": "/usr/local/bin/claude", "shell": "/bin/sh"},
		AgentVersions: map[string]string{"claude": "2.1.3"},
	}
	sessions := []client.Session{{ID: "abcd2345", Name: "one"}, {ID: "bcde3456", Name: "two"}}
	det := client.BuildHostDetails(h, &info, len(sessions))

	be := newFakeBackend()
	be.hosts = []client.Host{h}
	be.state["box"] = &fakeHost{info: info, sessions: sessions}
	hs := newHarness(t, be, 120, 40)

	sheetText := ansi.Strip((&details{host: "box"}).view(hs.m))
	for _, want := range []string{det.Target, "Trusted", "yes", det.System, det.Helper, "claude 2.1.3", det.Limits} {
		if !strings.Contains(sheetText, want) {
			t.Errorf("launcher details sheet lacks shared value %q:\n%s", want, sheetText)
		}
	}
	hostsText := ansi.Strip(hs.m.hostDetail(hs.m.hostByName("box"), 120))
	if !strings.Contains(hostsText, "trusted") {
		t.Errorf("launcher host detail lacks trust status: %q", hostsText)
	}
}

func TestWizardRootControlField(t *testing.T) {
	be := newFakeBackend()
	hs := newHarness(t, be, 80, 24)
	w := newWizard()
	w.in[0].set("dev@box.example")
	w.follow()
	hs.m.modal = w

	before := ansi.Strip(w.view(hs.m))
	if !strings.Contains(before, "Do you control root on this host?") || !strings.Contains(before, "no (untrusted)") {
		t.Fatalf("wizard initial view lacks root-control prompt:\n%s", before)
	}

	// Tab through Name (1), SSH config (2), Control root (3), then toggle with space.
	for range 3 {
		w.key(hs.m, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	if w.field != 3 {
		t.Fatalf("field = %d, want 3", w.field)
	}
	w.key(hs.m, tea.KeyPressMsg{Code: tea.KeySpace})
	if !w.trusted {
		t.Fatal("space on field 3 did not toggle trusted=true")
	}
	after := ansi.Strip(w.view(hs.m))
	if !strings.Contains(after, "yes (trusted)") {
		t.Fatalf("wizard toggled view lacks yes (trusted):\n%s", after)
	}

	// Submitting copies w.trusted onto w.host.
	w.key(hs.m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if !w.host.Trusted || w.host.Name != "box.example" {
		t.Fatalf("submitted host = %+v, want Trusted=true", w.host)
	}
}
