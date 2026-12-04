package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func isolatePrepareEnv(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	oldSelf, oldNS := SelfCgroup, CgroupNamespaces
	SelfCgroup = func() ([]byte, error) { return []byte("0::/user.slice/user-1000.slice/session-1.scope\n"), nil }
	CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })
}

func stubPrepareHooks(t *testing.T, probe api.CapProbe, onStart func(context.Context, *Manifest) error) *string {
	t.Helper()
	var createdID string
	oldProbe := prepareProbeFunc
	oldNew := prepareNewWalled
	oldStart := prepareStartProc
	oldHasImg := prepareHasMicroVMImage
	oldPoll := preparePollInterval
	oldTimeout := prepareBootTimeout
	t.Cleanup(func() {
		prepareProbeFunc = oldProbe
		prepareNewWalled = oldNew
		prepareStartProc = oldStart
		prepareHasMicroVMImage = oldHasImg
		preparePollInterval = oldPoll
		prepareBootTimeout = oldTimeout
	})
	preparePollInterval = 5 * time.Millisecond
	prepareHasMicroVMImage = func(string) bool { return true }
	prepareProbeFunc = func(context.Context) api.CapProbe { return probe }
	prepareNewWalled = func(_ context.Context, a NewArgs) (*SessionInfo, error) {
		if a.Agent != "shell" || a.MemoryMax != 512<<20 || a.CPUs != 1 || a.Preset != "locked" || len(a.Argv) != 1 || a.Argv[0] != "true" {
			t.Errorf("unexpected prepare NewArgs: %+v", a)
		}
		if len(a.Secrets) != 0 || a.SeedWorkspace {
			t.Errorf("prepare NewArgs must not pass secrets or seed: %+v", a)
		}
		id := NewID()
		createdID = id
		now := time.Now().UTC()
		m := &Manifest{
			Schema: 1, ID: id, Name: a.Name, CreatedAt: now,
			Agent:  AgentInfo{Kind: "custom", Argv: a.Argv},
			Cwd:    "/work",
			Limits: Limits{MemoryMax: a.MemoryMax, CPUs: a.CPUs},
			Run:    Runtime{Socket: paths.Socket(id)},
			Status: Status{State: StateStopped, Since: now},
			Wall:   &WallRecord{Level: a.Wall, Driver: readyDriverForLevel(probe, a.Wall), Runtime: "2026.11.0"},
		}
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			return nil, err
		}
		if err := m.Save(); err != nil {
			return nil, err
		}
		return &SessionInfo{ID: id, Name: a.Name}, nil
	}
	prepareStartProc = onStart
	return &createdID
}

func TestPrepareSandboxSuccessAndCleanup(t *testing.T) {
	isolatePrepareEnv(t)
	probe := api.CapProbe{
		OS: "linux", Arch: "amd64", MemTotal: 16 << 30,
		KVM:      api.KVM{Present: true, Usable: true},
		Runtimes: []string{"2026.11.0"},
		Walls:    []api.WallProbe{{Driver: "chv", Level: api.LevelMicroVM, OK: true}},
	}
	idPtr := stubPrepareHooks(t, probe, func(_ context.Context, m *Manifest) error {
		go func(id string) {
			time.Sleep(15 * time.Millisecond)
			if mm, err := LoadManifest(id); err == nil {
				code := 0
				mm.Status = Status{State: StateExited, ExitCode: &code}
				_ = mm.Save()
			}
		}(m.ID)
		return nil
	})

	res, err := PrepareSandbox(context.Background(), api.PrepareArgs{})
	if err != nil {
		t.Fatalf("PrepareSandbox: %v", err)
	}
	if res.Level != api.LevelMicroVM || res.Driver != "chv" || res.Runtime != "2026.11.0" || res.Skipped {
		t.Fatalf("unexpected PrepareResult: %+v", res)
	}
	if *idPtr == "" {
		t.Fatal("expected test session to be created")
	}
	if _, err := os.Stat(paths.SessionDir(*idPtr)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prepare session dir %s was not removed: %v", *idPtr, err)
	}
	if _, err := os.Stat(filepath.Join(paths.StateDir(), "sandboxes-started")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PrepareSandbox must not create or increment sandboxes-started: %v", err)
	}
}

func TestPrepareSandboxSkipsNoneLevel(t *testing.T) {
	isolatePrepareEnv(t)
	probe := api.CapProbe{OS: "linux", Arch: "amd64", MemTotal: 8 << 30}
	stubPrepareHooks(t, probe, func(context.Context, *Manifest) error {
		t.Fatal("startProc should not run for level none")
		return nil
	})
	res, err := PrepareSandbox(context.Background(), api.PrepareArgs{})
	if err != nil {
		t.Fatalf("PrepareSandbox(none): %v", err)
	}
	if res.Level != api.LevelNone || !res.Skipped {
		t.Fatalf("unexpected PrepareResult: %+v", res)
	}
}

func TestPrepareSandboxFailureAndTimeoutCleanup(t *testing.T) {
	isolatePrepareEnv(t)
	probe := api.CapProbe{
		OS: "linux", Arch: "amd64",
		Bwrap: true, LandlockABI: 4, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{{Driver: "process", Level: api.LevelProcess, OK: true}},
	}

	t.Run("boot error destroys session and returns sandbox_boot", func(t *testing.T) {
		idPtr := stubPrepareHooks(t, probe, func(_ context.Context, m *Manifest) error {
			m.Status = Status{State: StateErrored, Reason: "guest init failed to dial"}
			_ = m.Save()
			return nil
		})
		_, err := PrepareSandbox(context.Background(), api.PrepareArgs{Level: api.LevelProcess})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeSandboxBoot || !strings.Contains(pe.Message, "guest init failed to dial") {
			t.Fatalf("err = %v, want sandbox_boot", err)
		}
		if _, err := os.Stat(paths.SessionDir(*idPtr)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed prepare session %s was not cleaned up: %v", *idPtr, err)
		}
	})

	t.Run("timeout destroys session and returns sandbox_boot", func(t *testing.T) {
		idPtr := stubPrepareHooks(t, probe, func(context.Context, *Manifest) error { return nil })
		prepareBootTimeout = 60 * time.Millisecond
		_, err := PrepareSandbox(context.Background(), api.PrepareArgs{Level: api.LevelProcess})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeSandboxBoot {
			t.Fatalf("err = %v, want sandbox_boot timeout", err)
		}
		if _, err := os.Stat(paths.SessionDir(*idPtr)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("timed-out prepare session %s was not cleaned up: %v", *idPtr, err)
		}
	})

	t.Run("blocked start honours cancellation and cleans up after start exits", func(t *testing.T) {
		var startReturned atomic.Bool
		var cleanedAfterStart atomic.Bool
		oldCleanup := prepareCleanupSession
		t.Cleanup(func() { prepareCleanupSession = oldCleanup })

		idPtr := stubPrepareHooks(t, probe, func(ctx context.Context, m *Manifest) error {
			<-ctx.Done()
			// Simulate unwinding work writing inside the session dir after cancel.
			time.Sleep(30 * time.Millisecond)
			_ = os.WriteFile(filepath.Join(paths.SessionDir(m.ID), "late-file"), []byte("late"), 0o600)
			startReturned.Store(true)
			return ctx.Err()
		})
		prepareCleanupSession = func(id string) error {
			if startReturned.Load() {
				cleanedAfterStart.Store(true)
			}
			return oldCleanup(id)
		}
		// Long enough that the steps before the start (real disk writes,
		// slow under -race) never use it up, so the deadline always passes
		// inside the blocked start, which is what this test checks.
		prepareBootTimeout = 500 * time.Millisecond

		_, err := PrepareSandbox(context.Background(), api.PrepareArgs{Level: api.LevelProcess})
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeSandboxBoot {
			t.Fatalf("err = %v, want sandbox_boot", err)
		}
		if !startReturned.Load() {
			t.Fatal("PrepareSandbox returned before startProc exited")
		}
		if !cleanedAfterStart.Load() {
			t.Fatal("prepare cleanup ran before startProc finished unwinding")
		}
		if _, err := os.Stat(paths.SessionDir(*idPtr)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("late file survived prepare cleanup in %s: %v", *idPtr, err)
		}
	})

	t.Run("lost client cancels in-flight bridge sandbox.prepare and cleans up", func(t *testing.T) {
		var cleaned atomic.Bool
		oldCleanup := prepareCleanupSession
		t.Cleanup(func() { prepareCleanupSession = oldCleanup })

		started := make(chan struct{})
		idPtr := stubPrepareHooks(t, probe, func(context.Context, *Manifest) error {
			close(started)
			return nil
		})
		prepareCleanupSession = func(id string) error {
			err := oldCleanup(id)
			cleaned.Store(true)
			return err
		}

		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		bridgeDone := make(chan error, 1)
		go func() {
			bridgeDone <- RunBridge(c2sR, s2cW)
			_ = s2cW.Close()
		}()

		w := proto.NewWriter(c2sW)
		r := bufio.NewReader(s2cR)
		if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "client"}); err != nil {
			t.Fatal(err)
		}
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.THello {
			t.Fatalf("hello reply = %v %v", f, err)
		}
		args, _ := json.Marshal(api.PrepareArgs{Level: api.LevelProcess})
		if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "sandbox.prepare", Args: args}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for sandbox.prepare to start")
		}
		// Simulate lost client by closing the pipe.
		_ = c2sW.Close()
		select {
		case <-bridgeDone:
		case <-time.After(3 * time.Second):
			t.Fatal("RunBridge did not exit after client closed")
		}
		deadline := time.Now().Add(3 * time.Second)
		for !cleaned.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !cleaned.Load() {
			t.Fatal("prepare cleanup did not run after lost client")
		}
		if *idPtr != "" {
			if _, err := os.Stat(paths.SessionDir(*idPtr)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("lost-client prepare session %s was not cleaned up: %v", *idPtr, err)
			}
		}
	})
}

func TestPrepareSandboxRefusedInsideSession(t *testing.T) {
	if !sessionOps["sandbox.prepare"] {
		t.Fatal("sandbox.prepare must be listed in sessionOps")
	}
}

func TestPrepareSandboxCancelsNewWalledProbe(t *testing.T) {
	isolatePrepareEnv(t)
	probe := api.CapProbe{
		OS: "linux", Arch: "amd64",
		Bwrap: true, LandlockABI: 4, Seccomp: true, UserNS: true,
		Walls: []api.WallProbe{{Driver: "process", Level: api.LevelProcess, OK: true}},
	}
	oldProbe := prepareProbeFunc
	oldNew := prepareNewWalled
	oldProcProbe := probeProcessWall
	t.Cleanup(func() {
		prepareProbeFunc = oldProbe
		prepareNewWalled = oldNew
		probeProcessWall = oldProcProbe
	})
	prepareProbeFunc = func(context.Context) api.CapProbe { return probe }
	prepareNewWalled = newWalledContext

	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()
	var probeCtxCanceled atomic.Bool
	probeProcessWall = func(ctx context.Context) (bool, string, string, string) {
		parentCancel()
		select {
		case <-ctx.Done():
			probeCtxCanceled.Store(true)
		case <-time.After(300 * time.Millisecond):
		}
		return false, "", "cancelled", ""
	}

	_, err := PrepareSandbox(parentCtx, api.PrepareArgs{Level: api.LevelProcess})
	if err == nil {
		t.Fatal("PrepareSandbox succeeded after cancellation, want error")
	}
	if !probeCtxCanceled.Load() {
		t.Fatal("probeProcessWall context was not cancelled when PrepareSandbox parent ctx cancelled")
	}
}

func TestCleanupPrepareSessionRetainsSessionDirOnSlotDestroyFailure(t *testing.T) {
	isolatePrepareEnv(t)
	id := "prep2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "prepare-test",
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
		Status: Status{State: StateStopped, Since: time.Now().UTC()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	oldDestroy := launcherDestroyFn
	t.Cleanup(func() { launcherDestroyFn = oldDestroy })
	launcherDestroyFn = func(context.Context, string) error {
		return UserError("launcher_failed", "slot destroy failed", "Retry later.")
	}

	if err := cleanupPrepareSession(id); err == nil {
		t.Fatal("cleanupPrepareSession succeeded when OwnAccount slot destroy failed, want error")
	}
	if _, err := os.Stat(paths.Manifest(id)); err != nil {
		t.Fatalf("manifest.json was deleted despite failed slot destroy: %v", err)
	}
}
