package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestStopHookVerificationAndExecution(t *testing.T) {
	alertHome(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "hook.out")
	repoStop := filepath.Join(dir, "."+brand.Name, "stop")
	writeExecutable(t, repoStop, "#!/bin/sh\necho \"hook=$"+brand.Env("HOOK")+" id=$"+brand.Env("SESSION")+" name=$"+brand.Env("SESSION_NAME")+" dir=$"+brand.Env("SESSION_DIR")+"\" > "+shellQuote(out)+"\n")

	s, err := setupHash(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.stop != repoStop {
		t.Fatalf("setupHash stop = %q, want %q", s.stop, repoStop)
	}

	m := &Manifest{
		ID:        "stophk01",
		Name:      "app",
		Cwd:       dir,
		Env:       os.Environ(),
		StopHook:  repoStop,
		SetupHash: s.hash,
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	runStopHook(m)
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("trusted stop hook did not run: %v", err)
	}
	want := "hook=stop id=stophk01 name=app dir=" + dir
	if strings.TrimSpace(string(got)) != want {
		t.Fatalf("stop hook wrote %q, want %q", strings.TrimSpace(string(got)), want)
	}

	// Tamper with the repository stop script: stopHook must skip it, log a
	// warning, and fall back to the host's own stop hook if present.
	_ = os.Remove(out)
	writeExecutable(t, repoStop, "#!/bin/sh\necho tampered > "+shellQuote(out)+"\n")
	hostOut := filepath.Join(dir, "host-stop.out")
	writeExecutable(t, hostHookPath("stop"), "#!/bin/sh\necho host-stop > "+shellQuote(hostOut)+"\n")

	runStopHook(m)
	if _, err := os.Stat(out); err == nil {
		t.Fatal("tampered repository stop hook ran")
	}
	b, err := os.ReadFile(hostOut)
	if err != nil || strings.TrimSpace(string(b)) != "host-stop" {
		t.Fatalf("host fallback stop hook did not run: %q %v", string(b), err)
	}
	logBytes, err := os.ReadFile(paths.HolderLog(m.ID))
	if err != nil || !strings.Contains(string(logBytes), "skipped the stop script") {
		t.Fatalf("holder log missing skip warning: %v\n%s", err, logBytes)
	}
}

func TestStopHookTimeoutKillsProcessGroup(t *testing.T) {
	alertHome(t)
	fire := make(chan time.Time, 1)
	var fireOnce sync.Once
	triggerTimeout := func() {
		fireOnce.Do(func() {
			fire <- time.Now()
		})
	}
	t.Cleanup(setStopHookTimerForTest(func() (<-chan time.Time, func() bool) {
		return fire, func() bool { return true }
	}))

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "bg.pid")
	tmpPIDFile := pidFile + ".tmp"
	hook := filepath.Join(dir, "slow-stop")
	writeExecutable(t, hook, "#!/bin/sh\nsleep 30 &\necho $! > "+shellQuote(tmpPIDFile)+"\nmv "+shellQuote(tmpPIDFile)+" "+shellQuote(pidFile)+"\nsleep 30\n")

	m := &Manifest{
		ID:       "slowhk01",
		Name:     "slow",
		Cwd:      dir,
		Env:      os.Environ(),
		StopHook: hook,
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		runStopHook(m)
	}()
	t.Cleanup(func() {
		triggerTimeout()
		<-done
	})

	// Wait for the stop hook to spawn its background descendant and publish
	// bg.pid before firing the timeout, so slow script first-exec startup
	// (e.g. on macOS) cannot kill the hook before the PID file exists.
	pollDeadline := time.Now().Add(10 * time.Second)
	var bgPID int
	for time.Now().Before(pollDeadline) {
		if raw, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(raw), "\n") {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 0 {
				bgPID = pid
				break
			}
		}
		select {
		case <-done:
			t.Fatal("runStopHook returned before slow stop hook wrote bg.pid")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if bgPID <= 0 {
		t.Fatalf("timed out waiting for stop hook to write %s", pidFile)
	}

	firedAt := time.Now()
	triggerTimeout()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runStopHook did not return promptly after timeout fired")
	}
	if elapsed := time.Since(firedAt); elapsed > 2*time.Second {
		t.Fatalf("runStopHook took %v after timeout fired, want prompt stop", elapsed)
	}
	logBytes, err := os.ReadFile(paths.HolderLog(m.ID))
	if err != nil || !strings.Contains(string(logBytes), "stop hook timed out") {
		t.Fatalf("holder log missing timeout warning: %v\n%s", err, logBytes)
	}
	assertPIDGone(t, pidFile)
}

func TestStopHookNormalExitKillsBackgroundDescendants(t *testing.T) {
	alertHome(t)
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "bg.pid")
	hook := filepath.Join(dir, "bg-stop")
	writeExecutable(t, hook, "#!/bin/sh\nsleep 30 &\necho $! > "+shellQuote(pidFile)+"\nexit 0\n")

	m := &Manifest{
		ID:       "bghk0001",
		Name:     "bg",
		Cwd:      dir,
		Env:      os.Environ(),
		StopHook: hook,
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	runStopHook(m)
	assertPIDGone(t, pidFile)
}

func assertPIDGone(t *testing.T, pidFile string) {
	t.Helper()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read pid file %s: %v", pidFile, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid pid in %s: %q (%v)", pidFile, string(raw), err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("background descendant pid %d survived stop hook cleanup", pid)
}

func TestStopPropagatesUnitTeardownErrorsWithoutMarkingStopped(t *testing.T) {
	useTempHostDirs(t)
	oldPoll := stopUnitPollTimeout
	stopUnitPollTimeout = 60 * time.Millisecond
	t.Cleanup(func() { stopUnitPollTimeout = oldPoll })

	oldSys := systemctl
	systemctl = func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "show" {
			return []byte("loaded\n"), nil
		}
		return nil, errors.New("unit stop failed")
	}
	t.Cleanup(func() { systemctl = oldSys })

	now := time.Now().UTC()
	// 1. Unwalled Stop must fail and preserve Run.Unit and StateWorking.
	unwalledID := NewID()
	um := &Manifest{
		Schema: 1, ID: unwalledID, Name: "unwalled-stuck", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Run:    Runtime{Unit: "stuck-unwalled.service"},
		Status: Status{State: StateWorking, Since: now},
	}
	if err := um.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: unwalledID}); err == nil {
		t.Fatal("Stop(unwalled) succeeded despite stuck unit, want error")
	}
	reloaded, err := LoadManifest(unwalledID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Status.State == StateStopped || reloaded.Run.Unit == "" {
		t.Fatalf("failed Stop mutated manifest: state=%q unit=%q", reloaded.Status.State, reloaded.Run.Unit)
	}

	// 2. Walled Stop (stopSandbox) must fail and preserve Run.Unit and StateWorking.
	walledID := NewID()
	wm := &Manifest{
		Schema: 1, ID: walledID, Name: "walled-stuck", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Run:    Runtime{Unit: "stuck-walled.service"},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := wm.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: walledID}); err == nil {
		t.Fatal("Stop(walled) succeeded despite stuck unit, want error")
	}
	reloadedW, err := LoadManifest(walledID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedW.Status.State == StateStopped || reloadedW.Run.Unit == "" {
		t.Fatalf("failed walled Stop mutated manifest: state=%q unit=%q", reloadedW.Status.State, reloadedW.Run.Unit)
	}

	// 3. Keep-memory teardown must also propagate unit failure.
	kmID := NewID()
	km := &Manifest{
		Schema: 1, ID: kmID, Name: "km-stuck", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Run:    Runtime{Unit: "stuck-km.service"},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}
	if err := km.Save(); err != nil {
		t.Fatal(err)
	}
	listenMockSupervisorStop(t, kmID, false)
	if err := stopWalledHolderKeepMemory(kmID, km); err == nil {
		t.Fatal("stopWalledHolderKeepMemory succeeded despite stuck unit, want error")
	}

	// 4. Keep-memory teardown with no unit and no holder PID refuses to unlink
	// a socket that is still live.
	oldStopWait := stopWait
	oldKeepWait := keepMemoryStopWait
	stopWait = 20 * time.Millisecond
	keepMemoryStopWait = 20 * time.Millisecond
	t.Cleanup(func() {
		stopWait = oldStopWait
		keepMemoryStopWait = oldKeepWait
	})
	liveID := NewID()
	live := &Manifest{
		Schema: 1, ID: liveID, Name: "km-still-live", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}
	if err := live.Save(); err != nil {
		t.Fatal(err)
	}
	listenMockSupervisorStop(t, liveID, true)
	err = stopWalledHolderKeepMemory(liveID, live)
	if err == nil || !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("stopWalledHolderKeepMemory(still live, no unit/pid) = %v, want stop_failed", err)
	}
	if !alive(liveID) {
		t.Fatal("stopWalledHolderKeepMemory unlinked a live supervisor socket")
	}
}

func listenMockSupervisorStop(t *testing.T, id string, keepListening bool) {
	t.Helper()
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	})
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := proto.NewWriter(c)
		if _, err := proto.Read(r); err != nil {
			return
		}
		if err := w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "supervisor",
		}); err != nil {
			return
		}
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.TRequest {
			return
		}
		var req proto.Request
		if json.Unmarshal(f.Payload, &req) != nil {
			return
		}
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
		if !keepListening {
			_ = ln.Close()
			_ = os.Remove(sock)
			return
		}
		for {
			probe, perr := ln.Accept()
			if perr != nil {
				return
			}
			_ = probe.Close()
		}
	}()
}

func TestFinalizeStoppedSandboxPropagatesChildSaveErrorAndRespectsChildLocks(t *testing.T) {
	useTempHostDirs(t)
	oldWait := childLockWait
	childLockWait = 80 * time.Millisecond
	t.Cleanup(func() { childLockWait = oldWait })

	now := time.Now().UTC()
	pID, cLockedID, cGoodID := NewID(), NewID(), NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "prim", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	cLocked := &Manifest{
		Schema: 1, ID: cLockedID, Name: "child-locked", SandboxOf: pID, CreatedAt: now.Add(time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    pm.Cwd,
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	cGood := &Manifest{
		Schema: 1, ID: cGoodID, Name: "child-good", SandboxOf: pID, CreatedAt: now.Add(2 * time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    pm.Cwd,
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	for _, mm := range []*Manifest{pm, cLocked, cGood} {
		if err := mm.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Holding child lock blocks finalizeStoppedSandbox and deleteSandboxChildren.
	unlockChild, err := lockSession(cLockedID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := finalizeStoppedSandbox(pID, pID, pm, []*Manifest{cLocked, cGood}, false, "stopped"); err == nil {
		unlockChild()
		t.Fatal("finalizeStoppedSandbox succeeded while child lock was held")
	}
	if _, err := deleteSandboxChildren(pID); err == nil {
		unlockChild()
		t.Fatal("deleteSandboxChildren succeeded while child lock was held")
	}
	unlockChild()

	// 2. Child manifest save failure is propagated instead of discarded.
	cBadID := NewID()
	cBad := &Manifest{
		Schema: 1, ID: cBadID, Name: "child-bad", SandboxOf: pID, CreatedAt: now.Add(3 * time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    pm.Cwd,
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := cBad.Save(); err != nil {
		t.Fatal(err)
	}
	// Replace manifest.json with a directory so Save() fails.
	if err := os.Remove(paths.Manifest(cBadID)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.Manifest(cBadID), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := finalizeStoppedSandbox(pID, pID, pm, []*Manifest{cBad}, false, "stopped"); err == nil {
		t.Fatal("finalizeStoppedSandbox succeeded despite child manifest error")
	}
	// Clean up cBad so subsequent Stop retries only see valid children.
	_ = os.RemoveAll(paths.SessionDir(cBadID))

	// 3. Retrying Stop after a partial child failure reconciles the child.
	pm.Status.State = StateWorking
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	cLocked.Status.State = StateWorking
	if err := cLocked.Save(); err != nil {
		t.Fatal(err)
	}
	unlockChild, err = lockSession(cLockedID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: pID}); err == nil {
		unlockChild()
		t.Fatal("Stop(primary) succeeded while child lock was held")
	}
	unlockChild()
	// Primary is now stopped, cLocked is still working: retrying Stop must converge it.
	res, err := Stop(api.StopArgs{ID: pID})
	if err != nil {
		t.Fatalf("retry Stop(primary): %v", err)
	}
	if res.AlreadyStopped {
		t.Fatal("retry Stop(primary) reported AlreadyStopped=true while reconciling child")
	}
	reloadedChild, err := LoadManifest(cLockedID)
	if err != nil || reloadedChild.Status.State != StateStopped {
		t.Fatalf("child after retry Stop = (%v, %v), want stopped", reloadedChild, err)
	}
	res2, err := Stop(api.StopArgs{ID: pID})
	if err != nil || !res2.AlreadyStopped {
		t.Fatalf("third Stop(primary) = (%+v, %v), want AlreadyStopped=true", res2, err)
	}

	// 4. Retrying Stop after discardSavedMemoryIfPresent fails on a locked child
	// clears the child's MemoryKept flag and reports MemoryDiscarded.
	installFakeSnap := func(id string) {
		t.Helper()
		stage := filepath.Join(paths.SessionDir(id), ".stage-mem-test")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
			if err := os.WriteFile(filepath.Join(stage, f), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := InstallMemorySnapshot(id, stage, MemorySnapshotMeta{Driver: "chv", CPUs: 2, MemoryBytes: 2 << 30}); err != nil {
			t.Fatal(err)
		}
	}
	pm.Wall = &WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true}
	pm.Status.State = StateStopped
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	cLocked.Wall = &WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true}
	cLocked.Status.State = StateStopped
	if err := cLocked.Save(); err != nil {
		t.Fatal(err)
	}
	cGood.Wall = &WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true}
	cGood.Status.State = StateStopped
	if err := cGood.Save(); err != nil {
		t.Fatal(err)
	}
	installFakeSnap(pID)
	unlockChild, err = lockSession(cLockedID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: pID}); err == nil {
		unlockChild()
		t.Fatal("Stop(primary) discarding memory succeeded while child lock was held")
	}
	unlockChild()
	dRes, err := Stop(api.StopArgs{ID: pID})
	if err != nil {
		t.Fatalf("retry Stop(primary) after partial memory discard: %v", err)
	}
	if !dRes.MemoryDiscarded || dRes.AlreadyStopped {
		t.Fatalf("retry discard Stop = %+v, want MemoryDiscarded=true AlreadyStopped=false", dRes)
	}
	reloadedChild, err = LoadManifest(cLockedID)
	if err != nil || reloadedChild.Wall == nil || reloadedChild.Wall.MemoryKept {
		t.Fatalf("child after retry discard = (%+v, %v), want MemoryKept=false", reloadedChild, err)
	}

	// 5. Retrying Stop --keep-memory after primary was marked stopped with memory
	// reconciles a child that missed its update.
	pm.Wall.MemoryKept = true
	pm.Status.State = StateStopped
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	cLocked.Wall.MemoryKept = false
	cLocked.Status.State = StateWorking
	if err := cLocked.Save(); err != nil {
		t.Fatal(err)
	}
	installFakeSnap(pID)
	kmRes, err := Stop(api.StopArgs{ID: pID, KeepMemory: true})
	if err != nil {
		t.Fatalf("retry Stop(--keep-memory): %v", err)
	}
	if !kmRes.MemoryKept || kmRes.AlreadyStopped {
		t.Fatalf("retry Stop(--keep-memory) = %+v, want MemoryKept=true AlreadyStopped=false", kmRes)
	}
	reloadedChild, err = LoadManifest(cLockedID)
	if err != nil || reloadedChild.Status.State != StateStopped || reloadedChild.Wall == nil || !reloadedChild.Wall.MemoryKept {
		t.Fatalf("child after retry keep-memory = (%+v, %v), want stopped with MemoryKept=true", reloadedChild, err)
	}
	kmRes2, err := Stop(api.StopArgs{ID: pID, KeepMemory: true})
	if err != nil || !kmRes2.AlreadyStopped || !kmRes2.MemoryKept {
		t.Fatalf("second Stop(--keep-memory) = (%+v, %v), want AlreadyStopped=true MemoryKept=true", kmRes2, err)
	}

	// 6. Corrupt primary manifest returns an error instead of falling back to child alone;
	// missing primary reacquires child lock before mutating an orphaned child.
	if err := os.WriteFile(paths.Manifest(pID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: cGoodID}); err == nil {
		t.Fatal("Stop(child) succeeded with corrupt primary manifest, want error")
	}
	if err := os.Remove(paths.Manifest(pID)); err != nil {
		t.Fatal(err)
	}
	cGood.Status.State = StateWorking
	if err := cGood.Save(); err != nil {
		t.Fatal(err)
	}
	unlockGood, err := lockSession(cGoodID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stopSandbox(cGoodID, cGood, false); err == nil {
		unlockGood()
		t.Fatal("stopSandbox(orphaned child) mutated child without acquiring child lock")
	}
	unlockGood()
	if _, err := Stop(api.StopArgs{ID: cGoodID}); err != nil {
		t.Fatalf("Stop(orphaned child): %v", err)
	}
	reloadedGood, err := LoadManifest(cGoodID)
	if err != nil || reloadedGood.Status.State != StateStopped {
		t.Fatalf("orphaned child after Stop = (%+v, %v), want stopped", reloadedGood, err)
	}
}

func TestSandboxChildrenPropagatesUnreadableManifestAndChildResumeLocksPrimary(t *testing.T) {
	useTempHostDirs(t)
	now := time.Now().UTC()
	pID, cID := NewID(), NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "prim", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	cm := &Manifest{
		Schema: 1, ID: cID, Name: "child", SandboxOf: pID, CreatedAt: now.Add(time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    pm.Cwd,
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}

	// 1. Holding primary lock causes Resume(childID) to fail busy (primary-then-child lock order).
	unlockPrimary, err := lockSession(pID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Resume(api.ResumeArgs{ID: cID})
	unlockPrimary()
	if err == nil || !isProtoErrorCode(err, "busy") {
		t.Fatalf("Resume(child) while primary locked = %v, want busy", err)
	}

	// 1b. Stray non-ID / dot-prefixed dirs with corrupt manifests are ignored by sandboxChildren.
	for _, stray := range []string{"not-an-id", ".dot-tmp"} {
		strayDir := filepath.Join(paths.SessionsDir(), stray)
		if err := os.MkdirAll(strayDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(strayDir, "manifest.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if kids, err := sandboxChildren(pID); err != nil || len(kids) != 1 || kids[0].ID != cID {
		t.Fatalf("sandboxChildren with stray dirs = (%v, %v), want [%s]", kids, err, cID)
	}

	// 2. Unreadable child manifest causes sandboxChildren and Delete(primary) to fail.
	if os.Geteuid() != 0 {
		if err := os.Chmod(paths.Manifest(cID), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(paths.Manifest(cID), 0o600) })
		if _, err := sandboxChildren(pID); err == nil {
			t.Fatal("sandboxChildren ignored unreadable child manifest, want error")
		}
		if _, err := Delete(pID); err == nil {
			t.Fatal("Delete(primary) succeeded despite unreadable child manifest, want error")
		}
		if _, serr := os.Stat(paths.SessionDir(cID)); serr != nil {
			t.Fatalf("child dir unexpectedly removed: %v", serr)
		}
	}
}

func TestCheckResumeMemorySnapshotSizeUsesKnownHostName(t *testing.T) {
	useTempHostDirs(t)
	now := time.Now().UTC()
	id := NewID()
	m := &Manifest{
		Schema: 1, ID: id, Name: "mv1", HostName: "devbox", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Limits: Limits{CPUs: 2, MemoryMax: 2 << 30},
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(paths.SessionDir(id), ".stage-mem")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(filepath.Join(stage, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := InstallMemorySnapshot(id, stage, MemorySnapshotMeta{Driver: "chv", CPUs: 2, MemoryBytes: 2 << 30}); err != nil {
		t.Fatal(err)
	}

	err := checkResumeMemorySnapshotSize(m, api.ResumeArgs{ID: id, CPUs: 4})
	var pe *proto.Error
	if !errors.As(err, &pe) || !strings.Contains(pe.Hint, brand.Name+" stop devbox/"+id) {
		t.Fatalf("checkResumeMemorySnapshotSize(known HostName) = %#v, want hint with devbox/%s", err, id)
	}
	m.HostName = ""
	err = checkResumeMemorySnapshotSize(m, api.ResumeArgs{ID: id, CPUs: 4})
	if !errors.As(err, &pe) || !strings.Contains(pe.Hint, brand.Name+" stop <host>/"+id) {
		t.Fatalf("checkResumeMemorySnapshotSize(empty HostName) = %#v, want hint with <host>/%s", err, id)
	}
}
