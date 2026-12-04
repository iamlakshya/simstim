package tui

import (
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestOnSessionsReevaluatesCachedDoctorSnapshotWithoutFalseClockDrift(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	curNow := t0

	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "box", Trusted: true}}
	be.state["box"] = &fakeHost{}
	hs := newHarness(t, be, 120, 40)
	hs.m.now = func() time.Time { return curNow }

	h := hs.m.hostByName("box")
	if h == nil {
		t.Fatal("missing host box")
	}

	// Receive synchronized doctor snapshot at t0.
	hs.m.onDoctor(doctorMsg{
		name:       "box",
		gen:        h.gen,
		info:       client.HostInfo{Hostname: "box", HostTime: t0},
		observedAt: t0,
	})
	for _, item := range h.info.Health {
		if item.ID == "clock" {
			t.Fatalf("unexpected clock warning at t0: %+v", item)
		}
	}

	// Ten minutes later, onSessions refreshes sessions against the cached h.info.
	curNow = t0.Add(10 * time.Minute)
	hs.m.onSessions(sessionsMsg{
		name:    "box",
		gen:     h.gen,
		changes: h.changes,
		list:    nil,
	})
	for _, item := range h.info.Health {
		if item.ID == "clock" {
			t.Fatalf("onSessions mistook 10m snapshot age for clock drift: %+v", item)
		}
	}
}
