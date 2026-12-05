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
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestForkFailedChildStartStopsUnitAndCleansUp(t *testing.T) {
	t.Run("start_proc_error_stops_unit_and_removes_dir", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		parentID := "fail2345"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-src", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID, stoppedUnit string
		origStop := stopForkHolder
		stopForkHolder = func(id string, m *Manifest) error {
			stoppedID = id
			if m != nil {
				stoppedUnit = m.Run.Unit
			}
			return nil
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			return errors.New("socket never opened")
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil {
			t.Fatal("expected Fork error when child start fails")
		}
		if stoppedID == "" || stoppedUnit != brand.Name+"-s-"+stoppedID+".service" {
			t.Fatalf("stopForkHolder got id=%q unit=%q, want leaked unit stopped", stoppedID, stoppedUnit)
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed child dir still exists: %v", statErr)
		}
	})

	t.Run("errored_start_in_waitStarted_stops_unit_and_removes_dir", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		parentID := "fail6723"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-wait", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID, stoppedUnit string
		origStop := stopForkHolder
		stopForkHolder = func(id string, m *Manifest) error {
			stoppedID = id
			if m != nil {
				stoppedUnit = m.Run.Unit
			}
			return nil
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			m.Run.AgentPID = 0
			m.Status = Status{State: StateErrored, Since: time.Now().UTC(), Reason: "crash on start"}
			return m.Save()
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil {
			t.Fatal("expected Fork error when child enters StateErrored")
		}
		if stoppedID == "" || stoppedUnit != brand.Name+"-s-"+stoppedID+".service" {
			t.Fatalf("stopForkHolder got id=%q unit=%q, want errored unit stopped", stoppedID, stoppedUnit)
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("errored child dir still exists: %v", statErr)
		}
	})

	t.Run("stop_failure_retains_session_dir_and_surfaces_error", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

		parentID := "fail3456"
		parentWork := paths.WorkDir(parentID)
		if err := paths.EnsurePrivateDir(parentWork); err != nil {
			t.Fatal(err)
		}
		parent := &Manifest{
			Schema: 1, ID: parentID, Name: "fail-stop", Cwd: "/work",
			Limits: Limits{MemoryMax: 512 << 20},
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process", WorkspaceHost: parentWork, WorkspaceGuest: "/work"},
		}
		if err := parent.Save(); err != nil {
			t.Fatal(err)
		}

		var stoppedID string
		origStop := stopForkHolder
		stopForkHolder = func(id string, _ *Manifest) error {
			stoppedID = id
			return errors.New("unit refused to stop")
		}
		defer func() { stopForkHolder = origStop }()

		origSup := startSupervisor
		startSupervisor = func(m *Manifest) error {
			m.Run.Unit = brand.Name + "-s-" + m.ID + ".service"
			return errors.New("socket never opened")
		}
		defer func() { startSupervisor = origSup }()

		_, err := Fork(api.ForkArgs{ID: parentID})
		if err == nil || !strings.Contains(err.Error(), "unit refused to stop") {
			t.Fatalf("Fork err = %v, want surfaced stop error", err)
		}
		if stoppedID == "" {
			t.Fatal("stopForkHolder was not called")
		}
		if _, statErr := os.Stat(paths.SessionDir(stoppedID)); statErr != nil {
			t.Fatalf("failed child dir must be retained when stop fails: %v", statErr)
		}
	})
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
