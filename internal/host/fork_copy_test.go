package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestForkStoppedCopyDeadlineAndReservationRefreshDuringStart(t *testing.T) {
	t.Run("stopped_parent_copy_enforces_forkCopyTimeout", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		origTimeout := forkCopyTimeout
		forkCopyTimeout = time.Nanosecond
		t.Cleanup(func() { forkCopyTimeout = origTimeout })

		parent := &Manifest{
			Schema: 1, ID: "cpyt2345", Name: "copy-timeout",
			Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := paths.EnsurePrivateDir(paths.WorkDir(parent.ID)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(paths.WorkDir(parent.ID), "a.txt"), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)

		origAlive := forkParentAliveFunc
		forkParentAliveFunc = func(string) bool { return false }
		t.Cleanup(func() { forkParentAliveFunc = origAlive })

		_, _, _, err := copyForkChildrenData(parent, []string{"cpyc2345"})
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("copyForkChildrenData err = %v, want timeout error", err)
		}
	})

	t.Run("refresher_stays_active_during_sequential_child_starts", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		origLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 16 << 30 }
		t.Cleanup(func() { admitMemoryLimit = origLimit })

		origRefresh := forkReservationRefreshInterval
		forkReservationRefreshInterval = 15 * time.Millisecond
		t.Cleanup(func() { forkReservationRefreshInterval = origRefresh })

		parentID := "rfsh2345"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "refresh-seq", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var secondUpdatedBefore, secondUpdatedDuring time.Time
		startCall := 0
		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			startCall++
			if startCall == 1 {
				// Find the second admitted child and observe its UpdatedAt advancing while child 1 boots.
				ids, _ := listSessionIDs()
				for _, cid := range ids {
					if cid == parentID || cid == m.ID {
						continue
					}
					if other, err := LoadManifest(cid); err == nil {
						secondUpdatedBefore = other.UpdatedAt
						time.Sleep(80 * time.Millisecond)
						if after, err := LoadManifest(cid); err == nil {
							secondUpdatedDuring = after.UpdatedAt
						}
					}
				}
			}
			m.Run.AgentPID = 1234 + startCall
			m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
			return m.Save()
		}
		t.Cleanup(func() { startSupervisor = origSup })

		res, err := Fork(api.ForkArgs{ID: parentID, Count: 2})
		if err != nil {
			t.Fatalf("Fork(count=2): %v", err)
		}
		if len(res.Children) != 2 {
			t.Fatalf("children = %d, want 2", len(res.Children))
		}
		if !secondUpdatedDuring.After(secondUpdatedBefore) {
			t.Fatalf("second child UpdatedAt did not refresh during first child start: before=%v during=%v", secondUpdatedBefore, secondUpdatedDuring)
		}
	})
}

func TestHost2ForkRefreshesReservationsAndRevalidatesDrainBeforeStart(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	parent := &Manifest{
		Schema: 1, ID: "refr2345", Name: "live-src", Cwd: "/work",
		Limits: Limits{MemoryMax: 512 << 20},
		Status: Status{State: StateWorking, Since: time.Now().UTC()},
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: paths.WorkDir("refr2345"), WorkspaceGuest: "/work"},
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	oldAlive := forkParentAliveFunc
	oldReq := forkCopyRequestFunc
	oldRefresh := forkReservationRefreshInterval
	forkParentAliveFunc = func(id string) bool { return id == parent.ID }
	forkReservationRefreshInterval = 15 * time.Millisecond
	t.Cleanup(func() {
		forkParentAliveFunc = oldAlive
		forkCopyRequestFunc = oldReq
		forkReservationRefreshInterval = oldRefresh
	})

	var sawRefresh, childLockedDuringCopy bool
	forkCopyRequestFunc = func(_ string, op string, args any, _ time.Duration) (json.RawMessage, error) {
		req := args.(ForkCopyRequest)
		cid := req.Children[0]
		// Fork must hold each admitted child's op.lock across copying so
		// concurrent rename/delete cannot race with the child's lifecycle.
		var busyErr *proto.Error
		if u, lerr := lockSession(cid); lerr == nil {
			u()
		} else if errors.As(lerr, &busyErr) && busyErr.Code == "busy" {
			childLockedDuringCopy = true
		}
		before, err := LoadManifest(cid)
		if err != nil {
			t.Fatalf("load admitted child: %v", err)
		}
		// Wait for the refresher to tick rather than for a fixed time: under a
		// loaded full suite a 50 ms window sometimes passed with no tick.
		for deadline := time.Now().Add(5 * time.Second); !sawRefresh && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
			after, err := LoadManifest(cid)
			if err != nil {
				t.Fatalf("reload child during copy: %v", err)
			}
			sawRefresh = after.UpdatedAt.After(before.UpdatedAt)
		}

		// Turn drain on while the copy is in flight so pre-start revalidation must refuse.
		if _, err := SetDrain(true, "maintenance during copy"); err != nil {
			t.Fatalf("SetDrain: %v", err)
		}
		raw, _ := json.Marshal(ForkCopyResponse{Copied: true})
		return raw, nil
	}

	_, err := Fork(api.ForkArgs{ID: parent.ID})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeDraining {
		t.Fatalf("Fork after drain enabled during copy = %v, want proto.Error(draining)", err)
	}
	if !sawRefresh {
		t.Fatal("fork reservation refresher did not update child manifest UpdatedAt during copy")
	}
	if !childLockedDuringCopy {
		t.Fatal("Fork did not hold admitted child op.lock during copy")
	}
}

func TestHost2ForkCopyValidationAndStartTimeoutAndPolicyErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	parent := &Manifest{
		Schema: 1, ID: "valf2345", Name: "val-src", Cwd: "/work",
		Limits: Limits{MemoryMax: 512 << 20},
		Status: Status{State: StateWorking, Since: time.Now().UTC()},
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: paths.WorkDir("valf2345"), WorkspaceGuest: "/work"},
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	oldAlive := forkParentAliveFunc
	oldReq := forkCopyRequestFunc
	forkParentAliveFunc = func(id string) bool { return id == parent.ID }
	t.Cleanup(func() {
		forkParentAliveFunc = oldAlive
		forkCopyRequestFunc = oldReq
	})

	// 1. Malformed JSON from fork.copy must fail with fork_failed.
	forkCopyRequestFunc = func(string, string, any, time.Duration) (json.RawMessage, error) {
		return json.RawMessage(`{invalid`), nil
	}
	var pe *proto.Error
	if _, err := Fork(api.ForkArgs{ID: parent.ID}); !errors.As(err, &pe) || pe.Code != "fork_failed" {
		t.Fatalf("malformed fork.copy reply = %v, want fork_failed", err)
	}

	// 2. Copied == false from fork.copy must fail with fork_failed and remove admitted child.
	var noCopyChildID string
	forkCopyRequestFunc = func(_ string, _ string, args any, _ time.Duration) (json.RawMessage, error) {
		noCopyChildID = args.(ForkCopyRequest).Children[0]
		return json.RawMessage(`{"copied":false}`), nil
	}
	if _, err := Fork(api.ForkArgs{ID: parent.ID}); !errors.As(err, &pe) || pe.Code != "fork_failed" {
		t.Fatalf("Copied=false fork.copy reply = %v, want fork_failed", err)
	}
	if _, statErr := os.Stat(paths.SessionDir(noCopyChildID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Copied=false child dir still exists: %v", statErr)
	}

	// 2b. Transport/timeout error from running supervisor leaves rollback to
	// supervisor and retains the child manifest marked ForkCopyPending so
	// lifecycle operations (Resume, Restore, Fork, StartDeferred) refuse it.
	var transportChildID string
	forkCopyRequestFunc = func(_ string, _ string, args any, _ time.Duration) (json.RawMessage, error) {
		transportChildID = args.(ForkCopyRequest).Children[0]
		return nil, errors.New("read unix: i/o timeout")
	}
	if _, err := Fork(api.ForkArgs{ID: parent.ID}); !errors.As(err, &pe) || pe.Code != "fork_failed" {
		t.Fatalf("transport error fork.copy = %v, want fork_failed", err)
	}
	retained, rerr := LoadManifest(transportChildID)
	if rerr != nil || !retained.ForkCopyPending {
		t.Fatalf("retained child after ambiguous transport failure = (%+v, %v), want ForkCopyPending=true", retained, rerr)
	}
	if _, err := Resume(api.ResumeArgs{ID: transportChildID}); !errors.As(err, &pe) || pe.Code != "fork_incomplete" {
		t.Fatalf("Resume(ForkCopyPending child) = %v, want fork_incomplete", err)
	}
	if _, err := Fork(api.ForkArgs{ID: transportChildID}); !errors.As(err, &pe) || pe.Code != "fork_incomplete" {
		t.Fatalf("Fork(ForkCopyPending child) = %v, want fork_incomplete", err)
	}
	if _, err := StartDeferred(api.SessionStartArgs{ID: transportChildID}); !errors.As(err, &pe) || pe.Code != "bad_request" {
		t.Fatalf("StartDeferred(ForkCopyPending child) = %v, want bad_request", err)
	}
	if rres, ok := restoreOneWith(transportChildID, nil, BootID(), true, nil, nil, false); !ok || rres.Action != "skipped" || !strings.Contains(rres.Why, "fork copy") {
		t.Fatalf("restoreOneWith(ForkCopyPending child) = (%+v, %v), want skipped fork copy", rres, ok)
	}
	_ = removeSessionDir(paths.SessionDir(transportChildID))

	// 2c. Structured proto.Error refusal from supervisor confirms supervisor is done and cleans up child.
	var refusedChildID string
	forkCopyRequestFunc = func(_ string, _ string, args any, _ time.Duration) (json.RawMessage, error) {
		refusedChildID = args.(ForkCopyRequest).Children[0]
		return nil, &proto.Error{Code: "sandbox_stopped", Message: "stopped"}
	}
	if _, err := Fork(api.ForkArgs{ID: parent.ID}); !errors.As(err, &pe) || pe.Code != "sandbox_stopped" {
		t.Fatalf("refused fork.copy = %v, want sandbox_stopped", err)
	}
	if _, statErr := os.Stat(paths.SessionDir(refusedChildID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refused child dir still exists after terminal supervisor refusal: %v", statErr)
	}

	// 3. Startup timeout (waitStarted returns still-StateStarting manifest with AgentPID=0) must fail and clean up.
	forkCopyRequestFunc = func(string, string, any, time.Duration) (json.RawMessage, error) {
		return json.RawMessage(`{"copied":true}`), nil
	}
	oldTimeout := forkWaitStartTimeoutFunc
	forkWaitStartTimeoutFunc = func(*Manifest) time.Duration { return 20 * time.Millisecond }
	t.Cleanup(func() { forkWaitStartTimeoutFunc = oldTimeout })

	var stoppedID string
	oldStop := stopForkHolder
	stopForkHolder = func(id string, _ *Manifest) error { stoppedID = id; return nil }
	t.Cleanup(func() { stopForkHolder = oldStop })

	oldSup := startSupervisor
	startSupervisor = func(m *Manifest) error {
		if m.ForkCopyPending {
			t.Errorf("ForkCopyPending still true when startSupervisor called for %s", m.ID)
		}
		// Leave manifest in StateStarting with AgentPID == 0 to simulate startup timeout.
		m.Run.Unit = "test-unit.service"
		return m.Save()
	}
	t.Cleanup(func() { startSupervisor = oldSup })

	if _, err := Fork(api.ForkArgs{ID: parent.ID}); err == nil {
		t.Fatal("expected Fork error when child times out in StateStarting")
	}
	if stoppedID == "" {
		t.Fatal("stopForkHolder was not called on timed-out child")
	}
	if _, statErr := os.Stat(paths.SessionDir(stoppedID)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("timed-out child dir still exists: %v", statErr)
	}

	// 4. ApplyForkPolicyLayers propagates merge errors (e.g., invalid deny target) instead of ignoring them.
	badLayers := []api.Layer{{
		Kind:  api.LayerSession,
		Rules: []api.Rule{{Action: "deny", Door: string(api.DoorNet), Target: "bad host with spaces"}},
	}}
	child := &Manifest{ID: "polb2345", Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"}}
	if err := ApplyForkPolicyLayers(child, badLayers); err == nil {
		t.Fatal("ApplyForkPolicyLayers succeeded on invalid deny target, want error")
	}
}

func TestForkReservationRefresherRetireAndStopPreventsClobberOrResurrection(t *testing.T) {
	t.Run("retire_stops_refreshing_one_child_while_siblings_continue", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		origRefresh := forkReservationRefreshInterval
		forkReservationRefreshInterval = 5 * time.Millisecond
		t.Cleanup(func() { forkReservationRefreshInterval = origRefresh })

		now := time.Now().UTC()
		c1 := &Manifest{
			Schema: 1, ID: "rfret234", Name: "c1", CreatedAt: now,
			Status: Status{State: StateStarting, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		c2 := &Manifest{
			Schema: 1, ID: "rfret235", Name: "c2", CreatedAt: now,
			Status: Status{State: StateStarting, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		for _, m := range []*Manifest{c1, c2} {
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}
		}
		orig1, err := LoadManifest(c1.ID)
		if err != nil {
			t.Fatal(err)
		}
		orig2, err := LoadManifest(c2.ID)
		if err != nil {
			t.Fatal(err)
		}

		refresher := startForkReservationRefresher([]plannedForkChild{
			{idx: 0, manifest: c1},
			{idx: 1, manifest: c2},
		})
		defer refresher.stop()

		waitAdvance := func(id string, after time.Time) time.Time {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if cur, lerr := LoadManifest(id); lerr == nil && cur.UpdatedAt.After(after) {
					return cur.UpdatedAt
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Fatalf("manifest %s UpdatedAt did not advance past %v", id, after)
			return time.Time{}
		}

		// Both children refresh before retirement.
		_ = waitAdvance(c1.ID, orig1.UpdatedAt)
		c2Mark := waitAdvance(c2.ID, orig2.UpdatedAt)

		// Retire c1: c1 must not be overwritten even while still StateStarting,
		// whereas c2 continues refreshing.
		refresher.retire(c1.ID)
		c1Live, err := LoadManifest(c1.ID)
		if err != nil {
			t.Fatal(err)
		}
		c1Live.Run.Unit = "booting-unit.service"
		if err := c1Live.Save(); err != nil {
			t.Fatal(err)
		}
		retiredTS := c1Live.UpdatedAt

		c2Mark = waitAdvance(c2.ID, c2Mark)
		c2Mark = waitAdvance(c2.ID, c2Mark)

		after1, err := LoadManifest(c1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !after1.UpdatedAt.Equal(retiredTS) || after1.Run.Unit != "booting-unit.service" {
			t.Fatalf("retired child manifest was clobbered: unit=%q updated=%v, want booting-unit.service %v",
				after1.Run.Unit, after1.UpdatedAt, retiredTS)
		}

		// Removing retired c1's directory must not be resurrected while c2 keeps refreshing.
		if err := removeSessionDir(paths.SessionDir(c1.ID)); err != nil {
			t.Fatal(err)
		}
		_ = waitAdvance(c2.ID, c2Mark)
		if _, statErr := os.Stat(paths.SessionDir(c1.ID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("retired child directory was resurrected: stat err = %v", statErr)
		}

		// stop() is idempotent and prevents c2's removed directory from resurrecting.
		refresher.stop()
		refresher.stop()
		if err := removeSessionDir(paths.SessionDir(c2.ID)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
		if _, statErr := os.Stat(paths.SessionDir(c2.ID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stopped refresher resurrected child directory: stat err = %v", statErr)
		}
	})

	t.Run("failed_first_child_is_not_resurrected_while_second_child_boots", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		origLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 16 << 30 }
		t.Cleanup(func() { admitMemoryLimit = origLimit })

		origRefresh := forkReservationRefreshInterval
		forkReservationRefreshInterval = 5 * time.Millisecond
		t.Cleanup(func() { forkReservationRefreshInterval = origRefresh })

		origStop := stopForkHolder
		stopForkHolder = func(string, *Manifest) error { return nil }
		t.Cleanup(func() { stopForkHolder = origStop })

		parentID := "rfcl2345"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "refresh-fail1", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var failedID string
		calls := 0
		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			calls++
			if calls == 1 {
				failedID = m.ID
				return errors.New("first child boot failed")
			}
			// Give the refresher time to tick while child 2 boots after child 1 was cleaned up.
			time.Sleep(40 * time.Millisecond)
			m.Run.AgentPID = 2222
			m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
			return m.Save()
		}
		t.Cleanup(func() { startSupervisor = origSup })

		res, err := Fork(api.ForkArgs{ID: parentID, Count: 2})
		if err != nil {
			t.Fatalf("Fork(count=2): %v", err)
		}
		if len(res.Children) != 2 || res.Children[0].Error == nil || res.Children[1].Session == nil {
			t.Fatalf("unexpected Fork children: %+v", res.Children)
		}
		if failedID == "" {
			t.Fatal("failedID not recorded")
		}
		if _, statErr := os.Stat(paths.SessionDir(failedID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("cleaned-up first child %s was resurrected: stat err = %v", failedID, statErr)
		}
	})

	t.Run("direct_refresh_skips_child_when_op_lock_is_held", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		now := time.Now().UTC().Add(-time.Second)
		m := &Manifest{
			Schema: 1, ID: "rflk2345", Name: "locked-child", CreatedAt: now,
			Status: Status{State: StateStarting, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		before, err := LoadManifest(m.ID)
		if err != nil {
			t.Fatal(err)
		}
		unlock, err := lockSession(m.ID)
		if err != nil {
			t.Fatalf("lockSession: %v", err)
		}
		defer unlock()

		time.Sleep(10 * time.Millisecond)
		refreshForkChildReservations([]string{m.ID})

		after, err := LoadManifest(m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !after.UpdatedAt.Equal(before.UpdatedAt) {
			t.Fatalf("refreshForkChildReservations rewrote manifest while op.lock was held: before=%v after=%v", before.UpdatedAt, after.UpdatedAt)
		}
	})
}
