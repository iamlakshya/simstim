package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestWizard(t *testing.T) {
	be := newFakeBackend()
	be.probe = client.Platform{OS: "linux", Arch: "arm64"}
	be.known = []string{"bastion", "raspberry"}
	hs := newHarness(t, be, 80, 24)
	hs.key("n")
	if hs.m.modal != nil {
		t.Fatal("n did something on the first-run screen")
	}
	hs.key("a")
	w, ok := hs.m.modal.(*wizard)
	if !ok {
		t.Fatalf("a opened %T", hs.m.modal)
	}
	hs.key("down", "down")
	if w.in[0].value() != "raspberry" || w.in[1].value() != "raspberry" {
		t.Fatalf("picking from the SSH config gave %q, %q", w.in[0].value(), w.in[1].value())
	}
	hs.key("tab", "tab")
	hs.typeText("~/infra/ssh/config")
	hs.key("enter")
	if w.step != wzTest || w.err != nil || len(w.checks) != 3 {
		t.Fatalf("test step: %v %v %+v", w.step, w.err, w.checks)
	}
	hs.key("enter")
	if w.step != wzInstall {
		t.Fatalf("no consent screen: step %v", w.step)
	}
	hs.key("esc")
	if w.step != wzTest {
		t.Fatal("esc did not go back")
	}
	hs.key("enter", "enter")
	hasCall(t, be, "install raspberry")
	if !w.saved || w.step != wzReady {
		t.Fatalf("not ready: step %v, err %v", w.step, w.err)
	}
	want := client.Host{Name: "raspberry", SSH: "raspberry", SSHConfig: "~/infra/ssh/config"}
	if len(be.hosts) != 1 || be.hosts[0].Name != want.Name || be.hosts[0].SSHConfig != want.SSHConfig {
		t.Fatalf("saved %+v", be.hosts)
	}
	h := hs.m.hostByName("raspberry")
	if h == nil || !h.online() || be.dials["raspberry"] != 1 {
		t.Fatal("the wizard's connection was not adopted")
	}
	if hs.m.screen != scrSessions || hs.m.cur != "raspberry" {
		t.Fatal("the new host's sessions are not open")
	}
	// The host has no agents yet, so the checklist comes next
	// (guide_test.go follows it to the end).
	hs.key("enter")
	if w.step != wzAgents {
		t.Fatalf("after ready: step %v", w.step)
	}
}

func TestWizardSSHNeedsThePrompt(t *testing.T) {
	be := newFakeBackend()
	be.probeErr = &client.UserError{Msg: "cannot reach box: Permission denied (publickey).", Hint: "ssh box"}
	hs := newHarness(t, be, 80, 24)
	hs.key("a")
	hs.typeText("me@box.example")
	hs.key("tab", "ctrl+u")
	hs.typeText("box")
	hs.key("enter")
	w := hs.m.modal.(*wizard)
	_, hint := errText(w.err)
	if want := brand.Name + " host add box " + client.ShellQuote("me@box.example"); !strings.HasPrefix(hint, want) {
		t.Fatalf("hint %q, want it to start with %q", hint, want)
	}
}

func TestWizardChecksTheName(t *testing.T) {
	hs := newHarness(t, labBackend(), 80, 24)
	hs.key("a")
	hs.typeText("gcp-dev")
	hs.key("enter")
	w := hs.m.modal.(*wizard)
	if msg, _ := errText(w.err); msg != "there is already a host named gcp-dev" {
		t.Fatalf("error %q", msg)
	}
	if w.step != wzWhere {
		t.Fatal("it went on")
	}
}
