package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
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

func TestChildEarlyEventsBoundedAndDeduplicated(t *testing.T) {
	primaryID := host.NewID()
	childID := host.NewID()
	child := &sandboxSession{
		id:       childID,
		m:        &host.Manifest{Schema: 1, ID: childID},
		starting: true,
	}
	s := &Supervisor{
		id: primaryID,
		m:  &host.Manifest{Schema: 1, ID: primaryID},
		sessions: map[string]*sandboxSession{
			primaryID: {id: primaryID, m: &host.Manifest{Schema: 1, ID: primaryID}},
			childID:   child,
		},
	}

	for range maxEarlyEvents {
		s.applyGuestEvent(guest.Event{Type: "setup_output", Session: childID, Lines: []string{"line"}})
	}
	for i := range 200 {
		s.applyGuestEvent(guest.Event{Type: "ended", Session: childID, ExitCode: i % 2})
	}
	if len(child.earlyEvents) > maxEarlyEvents {
		t.Fatalf("len(child.earlyEvents) = %d, want <= %d", len(child.earlyEvents), maxEarlyEvents)
	}
	endedCount := 0
	for _, ev := range child.earlyEvents {
		if ev.Type == "ended" && ev.Session == childID {
			endedCount++
		}
	}
	if endedCount != 1 {
		t.Fatalf("child endedCount = %d, want 1 deduplicated ended event", endedCount)
	}
}

func TestStepRestoresDirtyFlagsWhenManifestSaveFails(t *testing.T) {
	tmp := testhome.TempDir(t, "dirty-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	primaryID := host.NewID()
	childID := host.NewID()
	for _, id := range []string{primaryID, childID} {
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			t.Fatal(err)
		}
		// Replace manifest.json with a non-empty directory so atomic rename fails.
		if err := os.MkdirAll(filepath.Join(paths.Manifest(id), "blocker"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	pm := &host.Manifest{Schema: 1, ID: primaryID, Name: "primary"}
	cm := &host.Manifest{Schema: 1, ID: childID, Name: "child", SandboxOf: primaryID}
	child := &sandboxSession{id: childID, m: cm, dirty: true}
	s := &Supervisor{
		id:     primaryID,
		m:      pm,
		dirty:  true,
		lastHB: time.Now(),
		opt: Options{
			HeartbeatTimeout: time.Minute,
			DiskUsageFunc:    func(string) (int64, int64, bool) { return 100 << 30, 200 << 30, true },
		},
		sessions: map[string]*sandboxSession{
			primaryID: {id: primaryID, m: pm},
			childID:   child,
		},
	}

	s.step()
	if !s.dirty {
		t.Fatal("s.dirty was cleared after failed manifest save in step(); want true for retry")
	}
	if !child.dirty {
		t.Fatal("child.dirty was cleared after failed child manifest save in step(); want true for retry")
	}

	// Clear the blockers: the next step() must persist both manifests and clear dirty.
	for _, id := range []string{primaryID, childID} {
		if err := os.RemoveAll(paths.Manifest(id)); err != nil {
			t.Fatal(err)
		}
	}
	s.step()
	if s.dirty || child.dirty {
		t.Fatalf("dirty flags remained set after retry succeeded: primary=%v child=%v", s.dirty, child.dirty)
	}
	if _, err := host.LoadManifest(primaryID); err != nil {
		t.Fatalf("primary manifest not persisted on retry: %v", err)
	}
	if _, err := host.LoadManifest(childID); err != nil {
		t.Fatalf("child manifest not persisted on retry: %v", err)
	}
}

func TestApplyGuestEndedDeduplicatesRepeatedClaims(t *testing.T) {
	tmp := testhome.TempDir(t, "eded-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "dedup-ended",
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{
		id:       id,
		m:        m,
		audit:    aud,
		sessions: map[string]*sandboxSession{id: {id: id, m: m}},
	}

	for range 20 {
		s.applyGuestEvent(guest.Event{Type: "ended", Session: id, ExitCode: 0})
	}
	if s.ended {
		t.Fatal("untrusted guest ended claim must not mark trusted s.ended=true")
	}
	raw, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), `"event":"guest_end"`); got != 1 {
		t.Fatalf("guest_end audit entries = %d, want 1:\n%s", got, string(raw))
	}
}
