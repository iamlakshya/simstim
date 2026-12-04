package tui

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
)

func TestGuideRent(t *testing.T) {
	be := newFakeBackend()
	be.probe = client.Platform{OS: "linux", Arch: "amd64"}
	l := be.Local().(*fakeLocal)
	l.sshErr = map[string]error{"dev@203.0.113.10": &client.UserError{Msg: "cannot log in to dev@203.0.113.10 with ssh yet: Permission denied (publickey).", Hint: "ssh dev@203.0.113.10"}}
	hs := newHarness(t, be, 100, 30)
	hs.key("s", "5")
	g := hs.m.modal.(*guide)
	if g.step != gdRentKey || g.plan.Key != "" {
		t.Fatalf("rent: step %v key %q", g.step, g.plan.Key)
	}
	if out := plainScreen(hs.m); !strings.Contains(out, "k make it now") {
		t.Fatalf("no key:\n%s", out)
	}
	l.mu.Lock()
	l.key = "~/.ssh/id_ed25519.pub"
	l.mu.Unlock()
	hs.key("enter") // check again: found
	hs.key("enter")
	if g.step != gdRentServer {
		t.Fatalf("step %v", g.step)
	}
	hs.typeText("not an address")
	hs.key("enter")
	if g.err == nil || g.step != gdRentServer {
		t.Fatal("a bad address went through")
	}
	hs.key("ctrl+u")
	hs.typeText("203.0.113.10")
	hs.key("enter", "enter")
	if g.step != gdRentUser || g.err == nil {
		t.Fatalf("the failed ssh check: step %v err %v", g.step, g.err)
	}
	if out := plainScreen(hs.m); !strings.Contains(out, "Permission denied (publickey)") {
		t.Fatalf("the error is hidden:\n%s", out)
	}
	l.mu.Lock()
	l.sshErr = nil
	l.mu.Unlock()
	hs.key("enter")
	if g.step != gdRentName {
		t.Fatalf("step %v, err %v", g.step, g.err)
	}
	hs.key("enter")
	if g.step != gdRentConfig || g.present {
		t.Fatalf("config: step %v present %v", g.step, g.present)
	}
	out := plainScreen(hs.m)
	for _, want := range []string{"Host my-server", "HostName 203.0.113.10", "User dev", "y add them"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if len(l.added) != 0 {
		t.Fatal("the config changed before the yes")
	}
	hs.key("y")
	if len(l.added) != 1 || l.added[0] != "Host my-server\n    HostName 203.0.113.10\n    User dev\n" {
		t.Fatalf("added %q", l.added)
	}
	hasCall(t, be, "ssh check my-server")
	w, ok := hs.m.modal.(*wizard)
	if !ok || w.host.Name != "my-server" || w.host.SSH != "my-server" || w.step != wzTest {
		t.Fatalf("the hand-over: %T %+v", hs.m.modal, w)
	}
}

func TestGuideRentConfigAddIsAsyncAndScoped(t *testing.T) {
	be := newFakeBackend()
	l := be.Local().(*fakeLocal)
	l.addErr = errors.New("read-only file")
	hs := newHarness(t, be, 80, 24)
	m := hs.m
	g := &guide{
		step: gdRentConfig,
		plan: onboard.RentPlan{Name: "srv", Addr: "203.0.113.10", User: "dev"},
	}
	m.modal = g

	cmd := g.key(m, tea.KeyPressMsg{Code: 'y', Text: "y"})
	if cmd == nil {
		t.Fatal("pressing y did not schedule an async command")
	}
	l.mu.Lock()
	addedNow := len(l.added)
	l.mu.Unlock()
	if addedNow != 0 || !g.run {
		t.Fatalf("AddSSHHost ran synchronously or guide did not mark run=true (added=%d run=%v)", addedNow, g.run)
	}

	// Execute the command and verify error handling sets g.asked and g.err.
	msg := cmd()
	_ = m.update(msg)
	if g.run || !g.asked || g.err == nil {
		t.Fatalf("after failed AddSSHHost: run=%v asked=%v err=%v", g.run, g.asked, g.err)
	}

	// Stale reply after stepping back must be ignored.
	l.addErr = nil
	g.asked, g.err = false, nil
	staleCmd := g.key(m, tea.KeyPressMsg{Code: 'y', Text: "y"})
	staleMsg := staleCmd()
	_ = g.back(m)
	_ = m.update(staleMsg)
	if g.step != gdRentName || g.present {
		t.Fatalf("stale rentConfigAddedMsg mutated stepped-back guide: step=%v present=%v", g.step, g.present)
	}
}

type spySSHLocal struct {
	onboard.Local
	calls atomic.Int32
}

func (s *spySSHLocal) SSHWorks(ctx context.Context, target string) error {
	s.calls.Add(1)
	return s.Local.SSHWorks(ctx, target)
}

func TestGuideSSHCheckSkipsWhenModalContextCancelled(t *testing.T) {
	be := newFakeBackend()
	spy := &spySSHLocal{Local: be.Local()}
	hs := newHarness(t, be, 80, 24)
	hs.m.be = ownerCreateBackend{Backend: be, local: spy}

	g := &guide{step: gdRentUser}
	hs.m.modal = g
	cmd := g.sshCheck(hs.m, "dev@203.0.113.10")
	// Cancel the guide step before the queued command executes.
	g.halt()
	if msg := cmd(); msg != nil {
		t.Fatalf("cancelled sshCheck returned %#v, want nil", msg)
	}
	if got := spy.calls.Load(); got != 0 {
		t.Fatalf("SSHWorks called %d times after modal cancellation, want 0", got)
	}
}
