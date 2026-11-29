package tui

import (
	"strings"
	"testing"
)

func grantLab(t *testing.T, allow []string) *harness {
	t.Helper()
	be := labBackend()
	be.state["atlas-dev"].grantRepo = "/home/dev/src/app"
	be.state["atlas-dev"].grantHash = "a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890"
	be.state["atlas-dev"].grantAllow = allow
	hs := newHarness(t, be, 80, 24)
	hs.m.motion = false
	return hs
}

func TestQuickStartAsksAboutRepositoryGrantsAndRemembersHash(t *testing.T) {
	hs := grantLab(t, []string{"api.stripe.com"})
	hs.key("n")
	hs.typeText("claude ~/src/app")
	hs.key("enter")

	ask, ok := hs.m.modal.(*grantAsk)
	if !ok {
		t.Fatalf("no grant modal; modal %T, calls %q", hs.m.modal, hs.be.callList())
	}
	out := plainScreen(hs.m)
	for _, want := range []string{
		"Allow repository network grants?",
		"a1b2c3d4e5f6",
		"api.stripe.com",
		"y allow",
		"n refuse",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in screen:\n%s", want, out)
		}
	}
	if ask.q.Repo != "/home/dev/src/app" || len(hs.be.attached) != 0 {
		t.Fatalf("unexpected state before answer: q=%+v attached=%d", ask.q, len(hs.be.attached))
	}

	hs.key("y")
	hasCall(t, hs.be, "remember-grants atlas-dev /home/dev/src/app hash=a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890 answers=map[api.stripe.com:true]")
	hasCall(t, hs.be, "new atlas-dev grant_hash=a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890 grant_answers=map[api.stripe.com:true]")
	if len(hs.be.attached) != 1 || hs.m.modal != nil {
		t.Fatalf("after yes: attached=%d modal=%T", len(hs.be.attached), hs.m.modal)
	}

	// Next start in the same repo with the same hash asks nothing.
	hs.key("n")
	hs.typeText("claude ~/src/app")
	hs.key("enter")
	if _, ok := hs.m.modal.(*grantAsk); ok || len(hs.be.attached) != 2 {
		t.Fatalf("asked again for same hash: modal=%T attached=%d", hs.m.modal, len(hs.be.attached))
	}

	// Changing the file's hash asks again and notes the change.
	hs.be.state["atlas-dev"].grantHash = "ffffffffffff0000ffffffffffff0000ffffffffffff0000ffffffffffff0000"
	hs.key("n")
	hs.typeText("claude ~/src/app")
	hs.key("enter")
	_, ok = hs.m.modal.(*grantAsk)
	if !ok {
		t.Fatalf("did not ask again after hash change: modal=%T", hs.m.modal)
	}
	out = plainScreen(hs.m)
	if !strings.Contains(out, "changed after you answered for") || !strings.Contains(out, "(ffffffffffff)") {
		t.Fatalf("changed screen did not mention hash change:\n%s", out)
	}
	hs.key("esc")
	if hs.m.modal != nil || len(hs.be.attached) != 2 {
		t.Fatalf("after esc: modal=%T attached=%d", hs.m.modal, len(hs.be.attached))
	}
}

func TestGrantModalMultiHostToggleAndSessionNotesToast(t *testing.T) {
	hs := grantLab(t, []string{"api.stripe.com", "hooks.stripe.com"})
	hs.be.state["atlas-dev"].grantNotes = []string{`.x/sandbox.toml asked for sandbox.preset = "open", which would loosen balanced; ignored`}

	hs.key("n")
	hs.typeText("claude ~/src/app")
	hs.key("enter")

	if _, ok := hs.m.modal.(*grantAsk); !ok {
		t.Fatalf("modal = %T, want *grantAsk", hs.m.modal)
	}
	// Toggle only the first host on, leave the second off, confirm with Enter.
	hs.key("space", "enter")
	hasCall(t, hs.be, "new atlas-dev grant_hash=a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890 grant_answers=map[api.stripe.com:true hooks.stripe.com:false]")
	if len(hs.be.attached) != 1 {
		t.Fatalf("attached = %d, want 1", len(hs.be.attached))
	}
	var sawNote bool
	for _, n := range hs.m.toasts.shown {
		if strings.Contains(n.text, `sandbox.preset = "open"`) {
			sawNote = true
		}
	}
	if !sawNote {
		t.Fatalf("expected info toast for ignored preset = open, got %+v", hs.m.toasts.shown)
	}
}
