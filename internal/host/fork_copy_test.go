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

		_, _, err := copyForkChildrenData(parent, []string{"cpyc2345"})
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
				for _, cid := range listSessionIDs() {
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

	var sawRefresh bool
	forkCopyRequestFunc = func(_ string, op string, args any, _ time.Duration) (json.RawMessage, error) {
		req := args.(ForkCopyRequest)
		cid := req.Children[0]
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

	// 2. Copied == false from fork.copy must fail with fork_failed.
	forkCopyRequestFunc = func(string, string, any, time.Duration) (json.RawMessage, error) {
		return json.RawMessage(`{"copied":false}`), nil
	}
	if _, err := Fork(api.ForkArgs{ID: parent.ID}); !errors.As(err, &pe) || pe.Code != "fork_failed" {
		t.Fatalf("Copied=false fork.copy reply = %v, want fork_failed", err)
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
