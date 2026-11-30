package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestNewSessionDialogPreFillsHostFromRuleAndShowsAttribution(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "mac1", SSH: "mac1", Trusted: true},
		{Name: "mac2", SSH: "mac2", Trusted: true},
		{Name: "nuc", SSH: "nuc", Trusted: true},
	}
	be.defaultHost = "nuc"
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Repos = map[string]client.PolicyLayer{
		"github.com/acme/*": {
			Sandbox: client.PolicySandbox{Host: []any{"mac1", "mac2"}},
		},
	}
	be.customSettings = &s
	for _, h := range be.hosts {
		be.state[h.Name] = &fakeHost{info: client.HostInfo{Agents: map[string]string{"shell": "/bin/sh"}}}
	}

	hs := newHarness(t, be, 120, 40)
	hs.m.screen, hs.m.cur = scrSessions, ""
	hs.m.repoOrigin = "github.com/acme/api"
	hs.m.openNewSession()

	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("modal = %T, want *newSession", hs.m.modal)
	}
	if d.host != "mac1" {
		t.Fatalf("pre-filled host = %q, want mac1", d.host)
	}
	if d.hostReason != "from the rule for github.com/acme/*" {
		t.Fatalf("hostReason = %q", d.hostReason)
	}
	rendered := ansi.Strip(d.view(hs.m))
	if !strings.Contains(rendered, "mac1, from the rule for github.com/acme/*") {
		t.Fatalf("dialog view missing rule attribution:\n%s", rendered)
	}

	// Changing the host row manually clears the rule attribution.
	d.field = 6
	d.hostKey(hs.m, "right")
	if d.host == "mac1" || d.hostReason != "" {
		t.Fatalf("after manual switch: host=%q reason=%q", d.host, d.hostReason)
	}
}

func TestHostDetailAndSheetShowLabels(t *testing.T) {
	h := client.Host{
		Name:    "mac1",
		SSH:     "dev@mac1.example",
		Trusted: true,
		Labels:  map[string]string{"location": "annex", "team": "core"},
	}
	be := newFakeBackend()
	be.hosts = []client.Host{h}
	be.state["mac1"] = &fakeHost{info: client.HostInfo{Distro: "Debian 13", CPUs: 4}}
	hs := newHarness(t, be, 140, 40)

	detailLine := ansi.Strip(hs.m.hostDetail(hs.m.hostByName("mac1"), 140))
	if !strings.Contains(detailLine, "location=annex, team=core") {
		t.Fatalf("hostDetail missing labels: %q", detailLine)
	}
	sheetText := ansi.Strip((&details{host: "mac1"}).view(hs.m))
	if !strings.Contains(sheetText, "Labels") || !strings.Contains(sheetText, "location=annex, team=core") {
		t.Fatalf("details sheet missing labels:\n%s", sheetText)
	}
}
