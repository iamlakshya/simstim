package supervisor

import (
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func TestEarlyEventsBoundedAndDeduplicatesLifecycle(t *testing.T) {
	s := &Supervisor{
		id:       host.NewID(),
		starting: true,
	}
	// Fill queue with non-lifecycle setup_output events.
	for range maxEarlyEvents {
		s.applyGuestEvent(guest.Event{Type: "setup_output", Lines: []string{"line"}})
	}
	// Repeated ended events for the same session must deduplicate rather than grow past cap.
	for i := range 50 {
		s.applyGuestEvent(guest.Event{Type: "ended", Session: s.id, ExitCode: i % 2})
	}
	if len(s.earlyEvents) > maxEarlyEvents {
		t.Fatalf("len(earlyEvents) = %d, want <= %d after repeated lifecycle events", len(s.earlyEvents), maxEarlyEvents)
	}
	endedCount := 0
	for _, ev := range s.earlyEvents {
		if ev.Type == "ended" && ev.Session == s.id {
			endedCount++
		}
	}
	if endedCount != 1 {
		t.Fatalf("endedCount = %d, want 1 deduplicated ended event", endedCount)
	}

	// Even forged lifecycle events with distinct fake session IDs must hit a hard cap.
	for i := range 200 {
		s.applyGuestEvent(guest.Event{Type: "ended", Session: fmt.Sprintf("fake-%03d", i)})
	}
	hardCap := maxEarlyEvents + maxEarlyLifecycleEvents
	if len(s.earlyEvents) > hardCap {
		t.Fatalf("len(earlyEvents) = %d, exceeded hard cap %d", len(s.earlyEvents), hardCap)
	}
}

func TestAgentIDHistoryCappedAndRateLimitsSyncSaves(t *testing.T) {
	id := host.NewID()
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Agent:  host.AgentInfo{Kind: "claude"},
	}
	s := &Supervisor{id: id, m: m}
	sess := &sandboxSession{id: id, m: m}

	now := time.Now()
	nowUTC := now.UTC()
	u1 := "11111111-1111-4111-8111-111111111111"
	u2 := "22222222-2222-4222-8222-222222222222"

	syncSaves := 0
	for i := range 200 {
		aid := u1
		if i%2 == 1 {
			aid = u2
		}
		if s.applyAgentID(sess, guest.Event{Type: "agent_id", AgentID: aid, IDSource: "hook"}, now, nowUTC) {
			syncSaves++
		}
	}
	if len(m.Agent.IDHistory) != maxAgentIDHistory {
		t.Fatalf("len(IDHistory) = %d, want %d", len(m.Agent.IDHistory), maxAgentIDHistory)
	}
	if syncSaves != 1 {
		t.Fatalf("syncSaves within 1s burst = %d, want 1", syncSaves)
	}
	if !s.dirty {
		t.Fatalf("expected s.dirty=true so tickLoop flushes deferred ID flips")
	}
}

func TestCheckpointSchedulingBoundsGoroutines(t *testing.T) {
	tmp := testhome.TempDir(t, "cpb-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	k := 5
	id := host.NewID()
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Checkpoints: &k},
	}
	s := &Supervisor{
		id:       id,
		m:        m,
		sessions: map[string]*sandboxSession{id: {id: id, m: m}},
		opt: Options{
			ProbeReflinkFunc: func(string) (bool, string) { return false, "ext4" },
		},
	}

	s.forkMu.Lock()
	before := runtime.NumGoroutine()
	for range 50 {
		s.applyGuestEvent(guest.Event{Type: "alert", Kind: alerts.TurnDone, TurnNS: int64(time.Second)})
	}
	time.Sleep(30 * time.Millisecond)
	during := runtime.NumGoroutine()

	s.mu.Lock()
	s.cpClosed = true
	s.mu.Unlock()
	s.forkMu.Unlock()
	s.cpWG.Wait()

	if delta := during - before; delta > 3 {
		t.Fatalf("50 turn_done alerts while forkMu held spawned %d goroutines, want at most 1 worker", delta)
	}
}
