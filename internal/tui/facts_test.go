package tui

import (
	"context"
	"errors"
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

func TestOnDoctorAndOnFactsTrackStaleDeduplicateWarningsAndIgnoreCancel(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "alpha", SSH: "alpha"}}
	be.state["alpha"] = &fakeHost{
		info: client.HostInfo{Distro: "Debian 13", CPUs: 4},
		facts: api.HostFacts{
			At:             now,
			MemForSessions: 14 << 30,
			Room:           12 << 30,
		},
	}
	hs := newHarness(t, be, 120, 28)
	hs.m.backToHosts()
	hc := hs.m.hostByName("alpha")

	// Cancellation does not mark stale or emit a warning toast.
	beforeToasts := len(hs.m.toasts.shown) + len(hs.m.toasts.queue)
	_ = hs.m.onDoctor(doctorMsg{name: "alpha", gen: hc.gen, err: context.Canceled})
	_ = hs.m.onFacts(factsMsg{name: "alpha", gen: hc.gen, err: context.Canceled})
	if hc.infoStale || hc.factsStale {
		t.Fatalf("cancellation marked host stale: infoStale=%v factsStale=%v", hc.infoStale, hc.factsStale)
	}
	if got := len(hs.m.toasts.shown) + len(hs.m.toasts.queue); got != beforeToasts {
		t.Fatalf("cancellation emitted %d toasts, want 0", got-beforeToasts)
	}

	// Non-cancel facts failure marks previous facts stale and emits one deduplicated warning with a hint.
	ferr := errors.New("rpc timeout")
	_ = hs.m.onFacts(factsMsg{name: "alpha", gen: hc.gen, err: ferr})
	_ = hs.m.onFacts(factsMsg{name: "alpha", gen: hc.gen, err: ferr})
	if !hc.factsStale {
		t.Fatal("failed facts refresh did not mark factsStale")
	}
	if view := ansi.Strip(hs.m.View().Content); !strings.Contains(view, "12 GiB room (stale)") {
		t.Fatalf("hosts view did not mark stale capacity:\n%s", view)
	}
	factsToasts := 0
	for _, ts := range append(append([]toast(nil), hs.m.toasts.shown...), hs.m.toasts.queue...) {
		if strings.Contains(ts.text, "Could not refresh capacity for alpha") && strings.Contains(ts.hint, "host doctor alpha") {
			factsToasts++
		}
	}
	if factsToasts != 1 {
		t.Fatalf("facts warning toasts = %d, want 1 deduplicated warning", factsToasts)
	}

	// Non-cancel doctor failure marks infoStale, deduplicates warning with hint, and clears on recovery.
	derr := errors.New("doctor failed")
	_ = hs.m.onDoctor(doctorMsg{name: "alpha", gen: hc.gen, err: derr})
	_ = hs.m.onDoctor(doctorMsg{name: "alpha", gen: hc.gen, err: derr})
	if !hc.infoStale {
		t.Fatal("failed doctor refresh did not mark infoStale")
	}
	if detail := ansi.Strip(hs.m.hostDetail(hc, 120)); !strings.Contains(detail, "info stale") {
		t.Fatalf("hostDetail missing info stale: %q", detail)
	}
	doctorToasts := 0
	for _, ts := range append(append([]toast(nil), hs.m.toasts.shown...), hs.m.toasts.queue...) {
		if strings.Contains(ts.text, "Could not check alpha") && strings.Contains(ts.hint, "host doctor alpha") {
			doctorToasts++
		}
	}
	if doctorToasts != 1 {
		t.Fatalf("doctor warning toasts = %d, want 1 deduplicated warning", doctorToasts)
	}

	// Successful refreshes clear both stale flags.
	_ = hs.m.onFacts(factsMsg{name: "alpha", gen: hc.gen, facts: api.HostFacts{MemForSessions: 14 << 30, Room: 10 << 30}})
	_ = hs.m.onDoctor(doctorMsg{name: "alpha", gen: hc.gen, info: client.HostInfo{Distro: "Debian 13", CPUs: 4}})
	if hc.factsStale || hc.infoStale || hc.factsErr != "" || hc.doctorErr != "" {
		t.Fatalf("recovery did not clear stale/error state: factsStale=%v infoStale=%v", hc.factsStale, hc.infoStale)
	}
}
