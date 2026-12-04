package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestWizardAgentsOnlyWhenNeeded(t *testing.T) {
	be := newFakeBackend()
	be.probe = client.Platform{OS: "linux", Arch: "arm64"}
	be.installed = true
	be.state["pi"] = &fakeHost{info: client.HostInfo{Distro: "Debian 13", Agents: map[string]string{"shell": "/bin/bash"}}, checks: []client.AgentCheck{
		agentReady("claude", "Claude Code", api.LoginYes), agentReady("codex", "Codex", api.LoginYes),
		agentReady("opencode", "opencode", api.LoginYes), agentReady("antigravity", "Antigravity CLI", api.LoginUnknown),
	}}
	hs := newHarness(t, be, 80, 24)
	hs.key("a")
	hs.typeText("pi")
	hs.key("enter", "enter")
	w := hs.m.modal.(*wizard)
	if !w.saved || w.wantsAgents() {
		t.Fatalf("saved %v, wants agents %v", w.saved, w.wantsAgents())
	}
	hs.key("enter")
	if _, ok := hs.m.modal.(*newSession); !ok {
		t.Fatalf("with every agent ready, enter opened %T", hs.m.modal)
	}
}

func TestWizardAgentsSkipAndStop(t *testing.T) {
	be := newFakeBackend()
	be.probe = client.Platform{OS: "linux", Arch: "arm64"}
	be.installed = true
	be.state["pi"] = &fakeHost{checks: []client.AgentCheck{agentReady("claude", "Claude Code", api.LoginNo)}}
	hs := newHarness(t, be, 80, 24)
	hs.key("a")
	hs.typeText("pi")
	hs.key("enter", "enter", "enter")
	w := hs.m.modal.(*wizard)
	// The fold opens on enter; space ticks a best-effort agent.
	hs.key("down", "down", "down", "down", "enter")
	if !w.unfold {
		t.Fatal("the fold did not open")
	}
	hs.key("space", "enter")
	if w.act.Kind != "install" || w.act.Agent.Kind != "gemini" {
		t.Fatalf("act %+v", w.act)
	}
	hs.key("s")
	if w.act.Kind != "login" || w.act.Agent.Kind != "claude" {
		t.Fatalf("after a skip: %+v", w.act)
	}
	hs.key("esc")
	if w.step != wzDone {
		t.Fatalf("esc did not stop: %v", w.step)
	}
	for _, c := range be.callList() {
		if strings.HasPrefix(c, "new pi") {
			t.Fatalf("a session started: %s", c)
		}
	}
	hs.key("esc")
	if hs.m.modal != nil {
		t.Fatal("esc did not close the summary")
	}
}

// agentsHarness is the wizard at "ready" on a new host pi, which has
// Claude Code, logged in, and no other agent.
func agentsHarness(t *testing.T, w, h int) *harness {
	be := newFakeBackend()
	be.probe = client.Platform{OS: "linux", Arch: "arm64"}
	be.installed = true
	be.state["pi"] = &fakeHost{info: client.HostInfo{Distro: "Debian 13", Arch: "arm64", CPUs: 4, MemTotal: 8 << 30, MemoryMax: 6551502848,
		Agents: map[string]string{"claude": "/home/dev/.local/bin/claude", "shell": "/bin/bash"}},
		checks: []client.AgentCheck{agentReady("claude", "Claude Code", api.LoginYes)}}
	installs(be)
	hs := newHarness(t, be, w, h)
	hs.m.motion = false
	hs.key("a")
	hs.typeText("pi")
	hs.key("enter", "enter")
	return hs
}
