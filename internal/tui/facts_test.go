package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestLauncherFirstFrameDoesNotWaitForFacts(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "alpha", SSH: "alpha"},
		{Name: "beta", SSH: "beta"},
	}
	be.state["alpha"] = &fakeHost{
		info: client.HostInfo{Distro: "Debian 13", CPUs: 4},
		facts: api.HostFacts{
			At:             now,
			OS:             "linux",
			Arch:           "amd64",
			Level:          api.LevelMicroVM,
			MemForSessions: 14 << 30,
			Room:           12 << 30,
		},
	}
	be.state["beta"] = &fakeHost{
		info: client.HostInfo{Distro: "Ubuntu 24.04", CPUs: 2},
		facts: api.HostFacts{
			At:             now,
			OS:             "linux",
			Arch:           "amd64",
			Level:          api.LevelGVisor,
			MemForSessions: 6 << 30,
			Room:           0,
		},
	}

	gate := make(chan struct{})
	be.factsHook = func(ctx context.Context, _ string) {
		select {
		case <-gate:
		case <-ctx.Done():
		}
	}

	m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
	t.Cleanup(m.Close)
	m.width, m.height = 120, 28

	// First frame renders immediately before Init/facts complete (decision 0011).
	first := ansi.Strip(m.View().Content)
	if !strings.Contains(first, "alpha") || !strings.Contains(first, "beta") {
		t.Fatalf("first frame missing hosts:\n%s", first)
	}
	if strings.Contains(first, "12 GiB room") {
		t.Fatalf("first frame unexpectedly waited for facts:\n%s", first)
	}

	// Unblock facts and verify hostRow shows both room and full.
	close(gate)
	hs := newHarness(t, be, 120, 28)
	view := ansi.Strip(hs.m.View().Content)
	if !strings.Contains(view, "12 GiB room") {
		t.Errorf("hosts view missing '12 GiB room' for alpha:\n%s", view)
	}
	if !strings.Contains(view, "full") {
		t.Errorf("hosts view missing 'full' for beta:\n%s", view)
	}
}

func TestLauncherPollsFactsEvery10SecondsAndClearsOnDisconnect(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{
		{Name: "alpha", SSH: "alpha"},
		{Name: "beta", SSH: "beta"},
	}
	be.state["alpha"] = &fakeHost{
		info: client.HostInfo{Distro: "Debian 13", CPUs: 4, DiskFree: 40 << 30},
		facts: api.HostFacts{
			At:             now,
			MemForSessions: 14 << 30,
			Room:           12 << 30,
		},
	}
	be.state["beta"] = &fakeHost{
		info: client.HostInfo{Distro: "Debian 13", CPUs: 4},
		facts: api.HostFacts{
			At:             now,
			MemForSessions: 8 << 30,
			Room:           6 << 30,
		},
	}

	hs := newHarness(t, be, 120, 28)
	be.mu.Lock()
	initialCalls := be.state["alpha"].factsCalls
	be.mu.Unlock()
	if initialCalls != 1 {
		t.Fatalf("initial alpha factsCalls = %d, want 1", initialCalls)
	}
	if got := ansi.Strip(hs.m.View().Content); !strings.Contains(got, "12 GiB room") || !strings.Contains(got, "6 GiB room") {
		t.Fatalf("hosts view missing initial room values:\n%s", got)
	}

	// Update host facts and fire one 10s facts tick.
	be.mu.Lock()
	be.state["alpha"].facts.Room = 4 << 30
	be.mu.Unlock()
	if factsEvery != 10*time.Second {
		t.Fatalf("factsEvery = %v, want 10s", factsEvery)
	}
	hs.send(factsTickMsg{})

	be.mu.Lock()
	afterTick := be.state["alpha"].factsCalls
	be.mu.Unlock()
	if afterTick != 2 {
		t.Fatalf("alpha factsCalls after factsTickMsg = %d, want 2", afterTick)
	}
	if got := ansi.Strip(hs.m.View().Content); !strings.Contains(got, "4 GiB room") {
		t.Fatalf("hosts view did not refresh to '4 GiB room':\n%s", got)
	}

	// Dropping alpha's connection clears its stale facts.
	hc := hs.m.hostByName("alpha")
	hs.send(connDoneMsg{name: "alpha", gen: hc.gen})
	if hc.facts != nil {
		t.Fatalf("alpha facts were not cleared on disconnect: %+v", hc.facts)
	}
}

type noFactsConn struct {
	*fakeConn
}

func (*noFactsConn) HasFeature(string) bool { return false }

func TestLauncherSkipsFactsOnHelperWithoutFactsFeature(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "oldbox", SSH: "oldbox"}}
	m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
	t.Cleanup(m.Close)

	fc := &noFactsConn{
		fakeConn: &fakeConn{be: be, name: "oldbox", done: make(chan struct{})},
	}
	hc := m.hostByName("oldbox")
	hc.status = stOnline
	hc.conn = cleanConn{fc}

	if cmd := m.fetchFacts(hc); cmd != nil {
		t.Fatal("fetchFacts returned a command for a helper without FeatureFacts")
	}
	if hc.factsing {
		t.Fatal("factsing should remain false when skipped")
	}
}
