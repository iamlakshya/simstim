package host

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func freeTestLauncherSlots() []LauncherSlotInfo {
	slots := make([]LauncherSlotInfo, launch.SlotCount)
	for i := range slots {
		slots[i] = LauncherSlotInfo{Slot: launch.SlotAccountName(i + 1), Index: i + 1}
	}
	return slots
}

func TestHost2CheckSlotAdmissionCountsStartingMicroVMs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// 15 slots in use, 1 free slot.
	slots := make([]LauncherSlotInfo, launch.SlotCount)
	for i := range slots {
		slots[i] = LauncherSlotInfo{
			Slot:  launch.SlotAccountName(i + 1),
			Index: i + 1,
			InUse: i < 15,
		}
		if i < 15 {
			slots[i].Session = "live2345"
		}
	}
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		return LauncherResp{OK: true, Slots: slots}, nil
	})
	defer restore()

	now := time.Now().UTC()
	// One admitted StateStarting separate-account microVM holds the 16th slot.
	starting := &Manifest{
		Schema:    1,
		ID:        "strt2345",
		Name:      "starting-vm",
		UpdatedAt: now,
		Run:       Runtime{BootID: BootID()},
		Status:    Status{State: StateStarting, Since: now},
		Wall:      &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}
	if err := starting.Save(); err != nil {
		t.Fatal(err)
	}

	cand := &Manifest{
		ID:       "cand2345",
		Name:     "candidate",
		HostName: "box",
		Wall:     &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
	}
	var pe *proto.Error
	err := checkSlotAdmission(cand)
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("checkSlotAdmission with 15 live + 1 starting = %v, want proto.Error(no_room)", err)
	}

	// Re-checking the same starting session (excludeID = starting.ID) must succeed.
	if err := checkSlotAdmission(starting); err != nil {
		t.Fatalf("checkSlotAdmission for existing starting session itself = %v, want nil", err)
	}

	// If that session already moved into a live slot, it must not be double-counted.
	slots[0].Session = starting.ID
	if err := checkSlotAdmission(cand); err != nil {
		t.Fatalf("checkSlotAdmission when starting session is already in live slots = %v, want nil", err)
	}
}

func TestHost2ForkOwnAccountCleanupCallsLauncherDestroyAndKeepsDirOnDestroyError(t *testing.T) {
	t.Run("copy_failure_destroys_copied_own_account_children", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		var mu sync.Mutex
		var copied, destroyed []string
		copyCount := 0
		restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
			var env struct {
				Op      string `json:"op"`
				To      string `json:"to"`
				Session string `json:"session"`
			}
			_ = json.Unmarshal(reqLine, &env)
			mu.Lock()
			defer mu.Unlock()
			switch env.Op {
			case launch.OpSlots:
				return LauncherResp{OK: true, Slots: freeTestLauncherSlots()}, nil
			case launch.OpCopy:
				copyCount++
				copied = append(copied, env.To)
				if copyCount == 2 {
					return LauncherResp{OK: false, Error: "disk full during second copy"}, nil
				}
				return LauncherResp{OK: true}, nil
			case launch.OpDestroy:
				destroyed = append(destroyed, env.Session)
				return LauncherResp{OK: true}, nil
			default:
				return LauncherResp{OK: true}, nil
			}
		})
		defer restore()

		origLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 16 << 30 }
		defer func() { admitMemoryLimit = origLimit }()

		parent := &Manifest{
			Schema: 1, ID: "parn2345", Name: "vm-src", Cwd: "/work",
			Limits: Limits{MemoryMax: 1 << 30},
			Status: Status{State: StateStopped, Since: time.Now().UTC()},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		_, err := Fork(api.ForkArgs{ID: parent.ID, Count: 2})
		if err == nil {
			t.Fatal("expected Fork error on second copy failure")
		}
		if len(copied) != 2 || len(destroyed) != 2 {
			t.Fatalf("copied=%v destroyed=%v, want LauncherDestroy called for both children", copied, destroyed)
		}
		for _, cid := range copied {
			if _, statErr := os.Stat(paths.SessionDir(cid)); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("child dir %s still exists after successful destroy: %v", cid, statErr)
			}
		}
	})

	t.Run("destroy_failure_keeps_session_dir_and_surfaces_error", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
			var env struct {
				Op string `json:"op"`
			}
			_ = json.Unmarshal(reqLine, &env)
			switch env.Op {
			case launch.OpSlots:
				return LauncherResp{OK: true, Slots: freeTestLauncherSlots()}, nil
			case launch.OpCopy:
				return LauncherResp{OK: true}, nil
			case launch.OpDestroy:
				return LauncherResp{OK: false, Error: "permission denied removing slot disk"}, nil
			default:
				return LauncherResp{OK: true}, nil
			}
		})
		defer restore()

		origLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 16 << 30 }
		defer func() { admitMemoryLimit = origLimit }()

		origStop := stopForkHolder
		stopForkHolder = func(string, *Manifest) error { return nil }
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(*Manifest) error { return errors.New("vmm start failed") }
		defer func() { startSupervisor = origSup }()

		parent := &Manifest{
			Schema: 1, ID: "parn6723", Name: "vm-src2", Cwd: "/work",
			Limits: Limits{MemoryMax: 1 << 30},
			Status: Status{State: StateStopped, Since: time.Now().UTC()},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		_, err := Fork(api.ForkArgs{ID: parent.ID})
		if err == nil {
			t.Fatal("expected Fork error")
		}
		if !strings.Contains(err.Error(), "cleanup failed") || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("error = %q, want cleanup failure detail surfaced", err.Error())
		}
		// Manifest directory for the failed child must be retained so the orphaned disk stays tracked.
		entries, rerr := os.ReadDir(paths.SessionsDir())
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(entries) != 2 {
			t.Fatalf("session dirs = %d, want 2 (parent + orphaned child manifest preserved)", len(entries))
		}
	})

	t.Run("deliver_secrets_failure_destroys_slot_once_and_keeps_dir_on_destroy_error", func(t *testing.T) {
		for _, failDestroy := range []bool{false, true} {
			name := "destroy_ok"
			if failDestroy {
				name = "destroy_err"
			}
			t.Run(name, func(t *testing.T) {
				home := testhome.TempDir(t, "fk")
				t.Setenv("HOME", home)
				t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
				t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
				t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

				var mu sync.Mutex
				destroyCalls := map[string]int{}
				restore := SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (LauncherResp, error) {
					var env struct {
						Op      string `json:"op"`
						Session string `json:"session"`
					}
					_ = json.Unmarshal(reqLine, &env)
					mu.Lock()
					defer mu.Unlock()
					switch env.Op {
					case launch.OpSlots:
						return LauncherResp{OK: true, Slots: freeTestLauncherSlots()}, nil
					case launch.OpCopy:
						return LauncherResp{OK: true}, nil
					case launch.OpDestroy:
						destroyCalls[env.Session]++
						if failDestroy {
							return LauncherResp{OK: false, Error: "permission denied removing slot disk"}, nil
						}
						if destroyCalls[env.Session] > 1 {
							return LauncherResp{OK: false, Error: "session " + env.Session + " not found"}, nil
						}
						return LauncherResp{OK: true}, nil
					default:
						return LauncherResp{OK: true}, nil
					}
				})
				defer restore()

				origLimit := admitMemoryLimit
				admitMemoryLimit = func() int64 { return 16 << 30 }
				defer func() { admitMemoryLimit = origLimit }()

				var stopped []string
				origStop := stopForkHolder
				stopForkHolder = func(id string, _ *Manifest) error { stopped = append(stopped, id); return nil }
				defer func() { stopForkHolder = origStop }()

				// Start succeeds without opening a socket, so deliverSecrets fails immediately.
				origSup := startSupervisor
				startSupervisor = func(*Manifest) error { return nil }
				defer func() { startSupervisor = origSup }()

				parent := &Manifest{
					Schema: 1, ID: "parn7345", Name: "vm-sec", Cwd: "/work",
					Limits:  Limits{MemoryMax: 1 << 30},
					Status:  Status{State: StateStopped, Since: time.Now().UTC()},
					Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
					Secrets: []string{"API_KEY"},
					Wall:    &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true, WorkspaceGuest: "/work"},
				}
				if err := parent.Save(); err != nil {
					t.Fatal(err)
				}

				_, err := Fork(api.ForkArgs{
					ID:      parent.ID,
					Secrets: map[string]api.Secret{"API_KEY": api.Secret("sk-test-secret")},
				})
				if err == nil {
					t.Fatal("expected Fork error when deliverSecrets fails")
				}
				if len(stopped) != 1 {
					t.Fatalf("stopForkHolder calls = %v, want 1", stopped)
				}
				cid := stopped[0]
				if got := destroyCalls[cid]; got != 1 {
					t.Fatalf("LauncherDestroy calls for %s = %d, want exactly 1", cid, got)
				}
				entries, rerr := os.ReadDir(paths.SessionsDir())
				if rerr != nil {
					t.Fatal(rerr)
				}
				if failDestroy {
					if !strings.Contains(err.Error(), "cleanup failed") || !strings.Contains(err.Error(), "permission denied") {
						t.Fatalf("error = %q, want cleanup failure detail surfaced", err.Error())
					}
					if len(entries) != 2 {
						t.Fatalf("session dirs = %d, want 2 (parent + preserved child manifest)", len(entries))
					}
				} else {
					var pe *proto.Error
					if !errors.As(err, &pe) || pe.Code != "secrets_failed" {
						t.Fatalf("error = %#v, want secrets_failed proto.Error", err)
					}
					if strings.Contains(err.Error(), "cleanup failed") {
						t.Fatalf("unexpected cleanup failure when single destroy succeeded: %q", err.Error())
					}
					if len(entries) != 1 {
						t.Fatalf("session dirs = %d, want 1 (only parent after child cleanup)", len(entries))
					}
				}
			})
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

func TestHost2LauncherStoreValidatesDigestAndExecRequiresAbsoluteSudo(t *testing.T) {
	// Invalid/relative digests must be rejected before os.Lstat or launcher invocation.
	called := false
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		called = true
		return LauncherResp{OK: true}, nil
	})
	defer restore()

	f := filepath.Join(t.TempDir(), "artefact.bin")
	if err := os.WriteFile(f, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "../etc/passwd", "not-hex", strings.Repeat("g", 64)} {
		if err := LauncherStore(context.Background(), f, bad); err == nil {
			t.Errorf("LauncherStore(%q) succeeded, want validation error", bad)
		}
	}
	if called {
		t.Fatal("LauncherStore called launcher for invalid digests")
	}

	// defaultLauncherExec rejects relative or missing sudo path without PATH lookup.
	oldSudo := launcherSudoPath
	t.Cleanup(func() { launcherSudoPath = oldSudo })
	launcherSudoPath = "sudo"
	if _, err := defaultLauncherExec(context.Background(), []byte(`{"op":"slots"}`), nil); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("defaultLauncherExec(relative sudo) = %v, want absolute-path error", err)
	}
	launcherSudoPath = filepath.Join(t.TempDir(), "no-such-sudo")
	if _, err := defaultLauncherExec(context.Background(), []byte(`{"op":"slots"}`), nil); err == nil {
		t.Fatal("defaultLauncherExec(missing sudo) succeeded, want error")
	}
}
