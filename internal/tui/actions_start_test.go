package tui

import (
	"context"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestLauncherStartPreparesPolicyLayersAndResources(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	base := labBackend()
	for i := range base.hosts {
		if base.hosts[i].Name == "atlas-dev" {
			base.hosts[i].Trusted = true
		}
	}
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Attach.DetachKey = "ctrl+\\"
	s.Sandbox.CPUs = 4
	s.Sandbox.Memory = "6G"
	s.Sandbox.MaxRun = "2h"
	s.Sandbox.Env = map[string]string{"APP_MODE": "sandbox"}
	s.Network.Allow = []string{"api.example.com"}

	be := &settingsOverrideBackend{fakeBackend: base, settings: s}
	hs := &harness{t: t, be: base, clock: now, results: make(chan tea.Msg, 4096)}
	m := New(context.Background(), be, Options{Now: func() time.Time { return hs.clock }})
	m.after = func(d time.Duration, msg tea.Msg) tea.Cmd { return func() tea.Msg { return timerMsg{d, msg} } }
	m.exec = func(c tea.ExecCommand, fn tea.ExecCallback) tea.Cmd { return func() tea.Msg { return fn(c.Run()) } }
	hs.m = m
	t.Cleanup(m.Close)
	hs.send(tea.WindowSizeMsg{Width: 80, Height: 24})
	hs.do(m.Init())

	hs.key("n", "enter")

	base.mu.Lock()
	args := base.state["atlas-dev"].lastNew
	base.mu.Unlock()
	if args.CPUs != 4 {
		t.Errorf("CPUs = %d, want 4", args.CPUs)
	}
	if args.MemoryMax != 6<<30 {
		t.Errorf("MemoryMax = %d, want %d", args.MemoryMax, int64(6<<30))
	}
	if args.MaxRunSeconds != 7200 {
		t.Errorf("MaxRunSeconds = %d, want 7200", args.MaxRunSeconds)
	}
	if args.Env["APP_MODE"] != "sandbox" {
		t.Errorf("Env[APP_MODE] = %q, want sandbox", args.Env["APP_MODE"])
	}
	hasAllow := false
	for _, l := range args.Layers {
		if l.Network != nil && slices.Contains(l.Network.Allow, "api.example.com") {
			hasAllow = true
		}
		for _, r := range l.Rules {
			if r.Action == "allow" && r.Target == "api.example.com" {
				hasAllow = true
			}
		}
	}
	if !hasAllow {
		t.Fatalf("expected api.example.com in prepared policy layers, got %+v", args.Layers)
	}
}
