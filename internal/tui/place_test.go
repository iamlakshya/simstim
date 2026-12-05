package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestNewSessionWithDefaultHost(t *testing.T) {
	t.Setenv(client.DefaultHostEnv(), "")
	be := labBackend()
	be.defaultHost = "gcp-dev"

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	// Open all-sessions view with no sessions so selectedHost/selectedPair are nil.
	hs.m.openHost(nil)
	for _, hc := range hs.m.hosts {
		hc.sessions = nil
	}
	hs.m.sel = sessKey{}

	// Pressing n resolves gcp-dev via client.ResolveHost and opens quick start.
	hs.key("n")
	if hs.m.prompt == nil || hs.m.prompt.mode != promptNew || hs.m.prompt.host != "gcp-dev" {
		t.Fatalf("after n with defaultHost=gcp-dev: prompt = %+v", hs.m.prompt)
	}

	// Ctrl+F switches to the full new-session dialog on gcp-dev with a Host row.
	hs.key("ctrl+f")
	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("expected *newSession modal, got %T", hs.m.modal)
	}
	if d.host != "gcp-dev" {
		t.Fatalf("dialog host = %q, want gcp-dev", d.host)
	}

	// Changing the Host row changes only this form's target, not the saved default.
	for d.field != 6 {
		hs.key("tab")
	}
	hs.key("left") // gcp-dev -> aws-gpu
	hs.key("left") // aws-gpu -> atlas-dev
	if d.host != "atlas-dev" {
		t.Fatalf("after switching Host row: host = %q, want atlas-dev", d.host)
	}
	if be.defaultHost != "gcp-dev" {
		t.Fatalf("saved defaultHost mutated to %q", be.defaultHost)
	}
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "New session on atlas-dev") || !strings.Contains(screen, "Host") {
		t.Fatalf("expected updated title and Host row in dialog:\n%s", screen)
	}
}

func TestNewSessionDefaultHostEnvAndSharedRefusal(t *testing.T) {
	be := labBackend()
	for i := range be.hosts {
		if be.hosts[i].Name == "aws-gpu" {
			be.hosts[i].Labels = map[string]string{"tier": "shared"}
		}
	}
	be.defaultHost = "aws-gpu"

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	hs.m.openHost(nil)
	for _, hc := range hs.m.hosts {
		hc.sessions = nil
	}
	hs.m.sel = sessKey{}

	// Shared host as default is ignored by ResolveHost -> newSessionHost returns nil.
	t.Setenv(client.DefaultHostEnv(), "")
	if h := hs.m.newSessionHost(); h != nil {
		t.Fatalf("shared defaultHost resolved to %q, want nil", h.name())
	}

	// DefaultHostEnv() overrides hosts.toml default.
	t.Setenv(client.DefaultHostEnv(), "atlas-dev")
	if h := hs.m.newSessionHost(); h == nil || h.name() != "atlas-dev" {
		t.Fatalf("env default resolved to %v, want atlas-dev", h)
	}
}

func TestNewSessionHostSwitchClearsStaleFoldersAndRefetches(t *testing.T) {
	t.Setenv(client.DefaultHostEnv(), "")
	be := labBackend()
	be.defaultHost = "gcp-dev"
	be.state["gcp-dev"].folders = []string{"~/gcp-only/"}
	be.state["atlas-dev"].folders = []string{"~/atlas-only/"}

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	hs.m.openHost(nil)
	for _, hc := range hs.m.hosts {
		hc.sessions = nil
	}
	hs.m.sel = sessKey{}

	hs.key("n")
	hs.key("ctrl+f")
	d, ok := hs.m.modal.(*newSession)
	if !ok {
		t.Fatalf("expected *newSession modal, got %T", hs.m.modal)
	}

	// Move to Folder (starts with "~") and type "/g" so gcp-dev populates ~/gcp-only/.
	hs.key("tab")
	if d.field != 1 {
		t.Fatalf("field = %d, want 1 (Folder)", d.field)
	}
	hs.typeText("/g")
	if !strings.Contains(strings.Join(d.suggest, ","), "~/gcp-only/") {
		t.Fatalf("expected ~/gcp-only/ in gcp-dev suggestions, got %v", d.suggest)
	}

	// Switch to Host row and pick atlas-dev: stale gcp-dev suggestions clear at once.
	for d.field != 6 {
		hs.key("tab")
	}
	hs.key("left") // gcp-dev -> aws-gpu
	hs.key("left") // aws-gpu -> atlas-dev
	if d.host != "atlas-dev" {
		t.Fatalf("dialog host = %q, want atlas-dev", d.host)
	}
	if len(d.suggest) != 0 || d.hints || d.si != 0 {
		t.Fatalf("expected cleared suggestions after host switch, got suggest=%v hints=%v si=%d", d.suggest, d.hints, d.si)
	}

	// Navigate backwards (shift+tab) to Folder; fetchFolders runs for atlas-dev.
	d.folder.set("~/a")
	for d.field != 1 {
		hs.key("shift+tab")
	}
	if !strings.Contains(strings.Join(d.suggest, ","), "~/atlas-only/") {
		t.Fatalf("expected ~/atlas-only/ after shift+tab back to Folder, got %v", d.suggest)
	}
	if strings.Contains(strings.Join(d.suggest, ","), "~/gcp-only/") {
		t.Fatalf("stale gcp-dev folder leaked into atlas-dev suggestions: %v", d.suggest)
	}
}

func TestRemovingDefaultHostClearsLauncherDefault(t *testing.T) {
	t.Setenv(client.DefaultHostEnv(), "")
	be := labBackend()
	be.defaultHost = "gcp-dev"

	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	hs.m.openHost(nil)
	for _, hc := range hs.m.hosts {
		hc.sessions = nil
	}
	hs.m.sel = sessKey{}

	if h := hs.m.newSessionHost(); h == nil || h.name() != "gcp-dev" {
		t.Fatalf("before remove: newSessionHost() = %v, want gcp-dev", h)
	}

	hs.m.removeHost("gcp-dev")
	if hs.m.defaultHost != "" {
		t.Fatalf("m.defaultHost after removeHost = %q, want empty", hs.m.defaultHost)
	}
	// Two hosts remain (atlas-dev, aws-gpu) with no default -> ResolveHost refuses.
	if h := hs.m.newSessionHost(); h != nil {
		t.Fatalf("after remove with 2 hosts left: newSessionHost() = %q, want nil", h.name())
	}
}
