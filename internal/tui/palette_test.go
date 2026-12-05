package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestPalette(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("down") // aws-gpu, offline
	hs.key("ctrl+o")
	p, ok := hs.m.modal.(*palette)
	if !ok {
		t.Fatalf("ctrl+o opened %T", hs.m.modal)
	}
	hs.typeText("session new")
	items := p.items(hs.m)
	if len(items) == 0 || items[0].c.name() != "session: new" || items[0].reason != "aws-gpu is offline" {
		t.Fatalf("first item %+v", items)
	}
	if !strings.Contains(plainScreen(hs.m), "New session · aws-gpu is offline") {
		t.Fatalf("the command does not say why it cannot run:\n%s", plainScreen(hs.m))
	}
	hs.key("enter")
	if hs.m.modal == nil {
		t.Fatal("a disabled command closed the palette")
	}
	hasToast(t, hs.m, "Not available: aws-gpu is offline.")
	hs.key("esc", "up", "enter", "ctrl+o")
	hs.typeText("toggle ended")
	hs.key("enter")
	if hs.m.modal != nil || !hs.m.hideExited {
		t.Fatal("the palette did not run the command")
	}
}

func TestHelpComesFromTheRegistry(t *testing.T) {
	for _, open := range []bool{false, true} {
		hs := home(t, 80, 36)
		if open {
			hs.key("enter")
		}
		hs.key("?")
		if _, ok := hs.m.modal.(*helpSheet); !ok {
			t.Fatalf("? opened %T", hs.m.modal)
		}
		out := plainScreen(hs.m)
		for _, c := range hs.m.cmds() {
			for _, b := range c.keys {
				// The sheet leaves out its own key: it is open already.
				if !c.hidden && c.applies(hs.m, b) && c.name() != "view: shortcuts" && !strings.Contains(out, keyName(b.key)) {
					t.Errorf("screen %v: the keys miss %s for %s", hs.m.screen, keyName(b.key), c.name())
				}
			}
		}
		hs.key("?")
		if hs.m.modal != nil {
			t.Fatal("? did not close the keys")
		}
	}
}

func TestKeyNames(t *testing.T) {
	for k, want := range map[string]string{"enter": "enter", "ctrl+o": "ctrl+o", "alt+e": optKey + "+e", "n": "n", "?": "?", "f2": "f2", "space": "space"} {
		if got := keyName(k); got != want {
			t.Errorf("keyName(%q) = %q, want %q", k, got, want)
		}
	}
}

func TestHelpAndQuickStartRespectReboundAndClaimedKeys(t *testing.T) {
	be := labBackend()
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Keymap = map[string]any{
		"view: shortcuts": "f1",
		"session: new":    "c",
		"session: rename": "j",
		"session: delete": "1",
		"host: details":   "2",
	}
	be.customSettings = &s
	hs := newHarness(t, be, 100, 36)

	// Hosts view footer must reflect claimed digit "2" (shows "1 3–9", not "1–9").
	hostsOut := plainScreen(hs.m)
	if strings.Contains(hostsOut, "1–9 jump") || !strings.Contains(hostsOut, "1 3–9 jump") {
		t.Fatalf("hosts footer did not exclude claimed digit 2:\n%s", hostsOut)
	}

	// Rebound view: shortcuts ("f1") toggles help sheet; old "?" does not close it.
	hs.key("f1")
	if _, ok := hs.m.modal.(*helpSheet); !ok {
		t.Fatalf("f1 opened %T, want *helpSheet", hs.m.modal)
	}
	hs.key("?")
	if hs.m.modal == nil {
		t.Fatal("old default ? closed helpSheet when view: shortcuts was rebound to f1")
	}
	hs.key("f1")
	if hs.m.modal != nil {
		t.Fatal("rebound f1 did not close helpSheet")
	}

	// On sessions screen, "j" and "1" are claimed by commands, so helpItems must
	// advertise "↑↓ k" (not "↑↓ jk") and "3–9" (since 1 and 2 are both claimed).
	hs.key("enter", "f1")
	items := hs.m.helpItems()
	var moveKey, jumpKey string
	for _, it := range items {
		switch it[1] {
		case "move":
			moveKey = it[0]
		case "open that row":
			jumpKey = it[0]
		}
	}
	if moveKey != "↑↓ k" {
		t.Fatalf("move help key with j claimed = %q, want %q", moveKey, "↑↓ k")
	}
	if jumpKey != "3–9" {
		t.Fatalf("jump help key with 1 and 2 claimed = %q, want %q", jumpKey, "3–9")
	}
	hs.key("esc")

	// openQuickStart on all-sessions view with no selected session or default host quotes rebound key "c".
	hs.m.openHost(nil)
	hs.m.sel = sessKey{}
	hs.m.defaultHost = ""
	hs.do(hs.m.openQuickStart())
	hasToast(t, hs.m, "Choose a host, then press c.")

	// openQuickStart with an auto host rule propagates hostReason onto the dialog.
	be2 := labBackend()
	s2 := client.DefaultSettings()
	s2.UI.Motion = "off"
	s2.Repos = map[string]client.PolicyLayer{
		"github.com/acme/*": {
			Sandbox: client.PolicySandbox{Host: client.HostAuto},
		},
	}
	be2.customSettings = &s2
	hs2 := newHarness(t, be2, 100, 36)
	hs2.m.screen, hs2.m.cur = scrSessions, ""
	hs2.m.sel = sessKey{}
	hs2.m.repoOrigin = "github.com/acme/api"
	hs2.do(hs2.m.openQuickStart())
	d, ok := hs2.m.modal.(*newSession)
	if !ok {
		t.Fatalf("openQuickStart with auto host rule opened %T, want *newSession", hs2.m.modal)
	}
	if !d.isAuto() || d.hostReason != "from the rule for github.com/acme/*" {
		t.Fatalf("auto dialog missing auto/hostReason: auto=%v reason=%q", d.isAuto(), d.hostReason)
	}
}
