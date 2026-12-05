package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestAdmitFailsClosedAndFactsWarnsOnCorruptManifest(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "process", Level: wall.Process, OK: true}})

	badDir := paths.SessionDir("badm2345")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest("badm2345"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	cand := &Manifest{
		ID:     "cand2345",
		Name:   "cand",
		Agent:  AgentInfo{Kind: "shell"},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		Limits: Limits{MemoryMax: 1 << 30},
	}
	err := admitSandbox(cand)
	if err == nil {
		t.Fatal("admitSandbox succeeded despite corrupt session manifest; want fail-closed error")
	}
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "host_unreadable" || pe.Hint == "" {
		t.Fatalf("admitSandbox err = %#v, want proto.Error{Code:host_unreadable} with hint", err)
	}

	nitroCand := &Manifest{
		ID:     "nitr2345",
		Name:   "nitr",
		Agent:  AgentInfo{Kind: "shell"},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "nitro"},
		Limits: Limits{MemoryMax: 1 << 30, CPUs: 2},
	}
	nitroErr := checkNitroAdmission(nitroCand, BootID(), time.Now().UTC(), 1<<30)
	var npe *proto.Error
	if !errors.As(nitroErr, &npe) || npe.Code != "host_unreadable" || npe.Hint == "" {
		t.Fatalf("checkNitroAdmission err = %#v, want proto.Error{Code:host_unreadable} with hint", nitroErr)
	}

	facts := Facts()
	found := false
	for _, h := range facts.Health {
		if h.ID == "sessions-unreadable" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Facts().Health = %+v, want sessions-unreadable warning", facts.Health)
	}
}

func TestRemoveAndPruneImagesFailClosedOnCorruptManifest(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "process", Level: wall.Process, OK: true}})

	badDir := paths.SessionDir("badm2346")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest("badm2346"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := RemoveImage("sha256:" + strings.Repeat("a", 64)); err == nil {
		t.Fatal("RemoveImage succeeded despite corrupt session manifest")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "sessions_unreadable" {
			t.Fatalf("RemoveImage err = %#v, want sessions_unreadable", err)
		}
	}
	if _, err := PruneImages(); err == nil {
		t.Fatal("PruneImages succeeded despite corrupt session manifest")
	}
}

func TestRemoveAndPruneImagesAcquirePlaceLock(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "process", Level: wall.Process, OK: true}})
	oldWait := placeLockWait
	placeLockWait = 40 * time.Millisecond
	t.Cleanup(func() { placeLockWait = oldWait })

	unlock, err := lockPlace()
	if err != nil {
		t.Fatalf("lockPlace: %v", err)
	}
	defer unlock()

	if _, err := RemoveImage("sha256:" + strings.Repeat("b", 64)); err == nil {
		t.Fatal("RemoveImage succeeded while place.lock was held")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "busy" {
			t.Fatalf("RemoveImage err = %#v, want busy", err)
		}
	}
	if _, err := PruneImages(); err == nil {
		t.Fatal("PruneImages succeeded while place.lock was held")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "busy" {
			t.Fatalf("PruneImages err = %#v, want busy", err)
		}
	}
}

func TestDeleteOwnAccountChecksLauncherDestroy(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "chv", Level: wall.MicroVM, OK: true}})
	fakeVMs := filepath.Join(t.TempDir(), "vms")
	if err := os.MkdirAll(fakeVMs, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetSlotVMsDirForTest(fakeVMs))

	writeOwnAccountSession := func(id string) {
		t.Helper()
		m := &Manifest{
			ID:     id,
			Name:   "vm-" + id,
			Agent:  AgentInfo{Kind: "shell"},
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
			Status: Status{State: StateStopped},
		}
		if err := m.Save(); err != nil {
			t.Fatalf("Save(%s): %v", id, err)
		}
	}

	// 1. Real destroy failure must abort deletion and preserve manifest.
	const idFail = "dea23456"
	writeOwnAccountSession(idFail)
	restore := SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		return LauncherResp{OK: false, Error: "slot VMM still shutting down"}, nil
	})
	res, err := Delete(idFail)
	restore()
	if err == nil || res.Deleted {
		t.Fatalf("Delete(%s) = (%+v, %v), want error and Deleted=false", idFail, res, err)
	}
	if _, serr := os.Stat(paths.Manifest(idFail)); serr != nil {
		t.Fatalf("manifest was removed despite LauncherDestroy failure: %v", serr)
	}

	// 2. "not found" while slot VM dir still exists must still fail closed.
	const idStillOnDisk = "dea23457"
	writeOwnAccountSession(idStillOnDisk)
	if err := os.MkdirAll(filepath.Join(fakeVMs, idStillOnDisk), 0o700); err != nil {
		t.Fatal(err)
	}
	restore = SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		return LauncherResp{OK: false, Error: fmt.Sprintf("session %s not found", idStillOnDisk)}, nil
	})
	res, err = Delete(idStillOnDisk)
	restore()
	if err == nil || res.Deleted {
		t.Fatalf("Delete(%s) = (%+v, %v), want failure while slot vm dir still exists", idStillOnDisk, res, err)
	}

	// 3. Confirmed absent (not found + no slot dir on disk) allows deletion.
	const idAbsent = "dea23452"
	writeOwnAccountSession(idAbsent)
	restore = SetSeparateAccountsForTest(true, func(_ context.Context, _ []byte, _ io.Reader) (LauncherResp, error) {
		return LauncherResp{OK: false, Error: fmt.Sprintf("session %s not found", idAbsent)}, nil
	})
	res, err = Delete(idAbsent)
	restore()
	if err != nil || !res.Deleted {
		t.Fatalf("Delete(%s) = (%+v, %v), want Deleted=true", idAbsent, res, err)
	}
	if _, serr := os.Stat(paths.SessionDir(idAbsent)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("session dir still exists after confirmed-absent delete: %v", serr)
	}
}

func TestOfflinePolicyLivenessAndLocking(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "process", Level: wall.Process, OK: true}})

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	const (
		reusedPID   = 424242
		helperPID   = 424243
		upgradedPID = 424244
		helperBin   = "/opt/helper/bin"
	)
	// Isolate procRoot with deterministic /proc/<pid>/exe symlinks rather than
	// spawning a real sleep child and inspecting /proc: on Linux 6.12+, Go's
	// forkExec O_CLOEXEC status pipe can report execve start while
	// /proc/<pid>/exe still transiently points at the parent test binary.
	fakeProc(t, map[string]string{
		strconv.Itoa(reusedPID) + "/exe":   "->/usr/bin/sleep",
		strconv.Itoa(helperPID) + "/exe":   "->" + selfExe,
		strconv.Itoa(upgradedPID) + "/exe": "->" + helperBin + " (deleted)",
	})

	// Previous boot PID must not be treated as live even if HolderPID matches a
	// running process (or the helper executable when BootID is available).
	staleBoot := &Manifest{
		ID:  NewID(),
		Run: Runtime{BootID: "previous-boot-id", HolderPID: os.Getpid()},
	}
	if liveSessionForPolicy(staleBoot) {
		t.Fatal("liveSessionForPolicy returned true for previous-boot manifest")
	}
	boot := BootID()
	if boot != "" {
		staleMatchingExe := &Manifest{
			ID:  NewID(),
			Run: Runtime{BootID: "previous-boot-id", HolderPID: helperPID},
		}
		if liveSessionForPolicy(staleMatchingExe) {
			t.Fatal("liveSessionForPolicy returned true for previous-boot manifest with matching helper exe")
		}
	}

	// An unrelated running process reusing HolderPID must not be treated as live.
	reused := &Manifest{
		ID:  NewID(),
		Run: Runtime{BootID: boot, HolderPID: reusedPID},
	}
	if liveSessionForPolicy(reused) {
		t.Fatal("liveSessionForPolicy returned true for unrelated process reusing HolderPID")
	}

	// Positive controls confirming fakeProc is consulted for both the current
	// helper executable and a deleted upgraded HolderBinary.
	liveHelper := &Manifest{
		ID:  NewID(),
		Run: Runtime{BootID: boot, HolderPID: helperPID},
	}
	if !liveSessionForPolicy(liveHelper) {
		t.Fatal("liveSessionForPolicy returned false for live helper executable")
	}
	upgradedHelper := &Manifest{
		ID:           NewID(),
		HolderBinary: helperBin,
		Run:          Runtime{BootID: boot, HolderPID: upgradedPID},
	}
	if !liveSessionForPolicy(upgradedHelper) {
		t.Fatal("liveSessionForPolicy returned false for live upgraded HolderBinary")
	}

	// Offline policy.add must respect op.lock (return busy when locked) and save under lock.
	id := NewID()
	m := &Manifest{
		ID:     id,
		Name:   "pol-sess",
		Agent:  AgentInfo{Kind: "shell"},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		Status: Status{State: StateStopped},
		Run:    Runtime{BootID: "old-boot", HolderPID: os.Getpid()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	runBridgePolicyAdd := func(target string) proto.Response {
		t.Helper()
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		args, _ := json.Marshal(api.PolicyAddArgs{ID: id, Action: "allow", Target: target})
		b.handlePolicy(proto.Request{ID: 1, Op: api.OpPolicyAdd, Args: args})
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if f.Type != proto.TResponse {
			t.Fatalf("reply kind = %d, want TResponse", f.Type)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("unmarshal reply: %v", err)
		}
		return resp
	}

	unlock, err := lockSession(id)
	if err != nil {
		t.Fatalf("lockSession: %v", err)
	}
	resp := runBridgePolicyAdd("example.com")
	unlock()
	if resp.Error == nil || resp.Error.Code != "busy" {
		t.Fatalf("policy.add while locked = %+v, want busy error", resp.Error)
	}

	// Unlocked offline policy.add succeeds even with stale BootID + HolderPID.
	resp = runBridgePolicyAdd("example.com")
	if resp.Error != nil {
		t.Fatalf("policy.add unlocked error = %+v", resp.Error)
	}
	reloaded, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Policy == nil || len(reloaded.Policy.Rules) == 0 {
		t.Fatalf("reloaded manifest missing saved policy rule: %+v", reloaded.Policy)
	}
}

func TestAlertsSetAddSerialisedAndBadJSONRejected(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")

	for _, op := range []string{api.OpAlertsTest, api.OpAlertsLog} {
		_, err := alertsRequest(context.Background(), op, json.RawMessage("{not valid"))
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "bad_request" {
			t.Fatalf("alertsRequest(%s, bad json) = %#v, want bad_request", op, err)
		}
	}

	var pe *proto.Error
	if err := alertsError(errors.New("disk full")); !errors.As(err, &pe) || pe.Hint == "" {
		t.Fatalf("alertsError returned %#v, want non-empty Hint", err)
	}

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := AlertsSet(api.AlertsSetArgs{
				Add: true,
				Config: api.AlertsConfig{
					Destinations: []api.AlertDestination{{
						Type: "command",
						Run:  fmt.Sprintf("echo dest-%d", idx),
					}},
				},
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AlertsSet(Add): %v", err)
	}

	info := AlertsGet()
	if !info.Exists || info.Config == nil || len(info.Config.Destinations) != workers {
		got := 0
		if info.Config != nil {
			got = len(info.Config.Destinations)
		}
		t.Fatalf("AlertsGet destinations = %d, want %d (info=%+v)", got, workers, info)
	}
}

func TestPruneCheckpointsReportsErrorsAndPreservesSidecarOnDiskError(t *testing.T) {
	dir := t.TempDir()
	oldCP := "20261130T100000.000Z"
	newCP := "20261130T120000.000Z"

	for _, name := range []string{oldCP, newCP} {
		if err := WriteCheckpointRecord(filepath.Join(dir, name+".json"), CheckpointRecord{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	// Make oldCP.disk a non-empty directory so os.Remove fails reliably (even as root).
	blockerDir := filepath.Join(dir, oldCP+".disk")
	if err := os.MkdirAll(blockerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockerDir, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, newCP+".disk"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := PruneCheckpoints(dir, 1, "")
	if err == nil {
		t.Fatal("PruneCheckpoints returned nil despite failed .disk removal")
	}
	if _, serr := os.Stat(filepath.Join(dir, oldCP+".json")); serr != nil {
		t.Fatalf("sidecar %s.json was deleted even though .disk removal failed: %v", oldCP, serr)
	}

	// Non-ErrNotExist error on extraDiskDir (regular file -> ENOTDIR) must be returned.
	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()
	if err := WriteCheckpointRecord(filepath.Join(cleanDir, oldCP+".json"), CheckpointRecord{Name: oldCP}); err != nil {
		t.Fatal(err)
	}
	if err := pruneCheckpointsIn(cleanDir, notADir, 0, ""); err == nil {
		t.Fatal("pruneCheckpointsIn ignored non-ErrNotExist error on extraDiskDir")
	}
}

func TestScanSessionManifestsSkipsNonIDAndDotDirsConsistently(t *testing.T) {
	setupAdmitTestEnv(t, 16<<30, []wall.Probe{{Driver: "process", Level: wall.Process, OK: true}})

	// Dot-prefixed and non-ID directories containing malformed manifests must
	// be skipped consistently across admission, Nitro admission, and image scans.
	for _, stray := range []string{".staging", "not_a_session_id"} {
		dir := filepath.Join(paths.SessionsDir(), stray)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	manifests, err := loadAllSessionManifests()
	if err != nil || len(manifests) != 0 {
		t.Fatalf("loadAllSessionManifests() = (%d, %v), want (0, nil)", len(manifests), err)
	}
	if _, _, err := scanReservedSandboxFootprint(BootID(), "", time.Now().UTC()); err != nil {
		t.Fatalf("scanReservedSandboxFootprint() = %v, want nil", err)
	}
	if _, err := reservedNitroFootprint(BootID(), "", time.Now().UTC()); err != nil {
		t.Fatalf("reservedNitroFootprint() = %v, want nil", err)
	}
}

func TestBridgeFeaturesAndJournalAccessTestHooks(t *testing.T) {
	origFeatures := BridgeFeatures()
	restoreFeat := SetBridgeFeaturesForTest([]string{"custom.test"})
	if got := BridgeFeatures(); len(got) != 1 || got[0] != "custom.test" {
		restoreFeat()
		t.Fatalf("BridgeFeatures() after override = %v, want [custom.test]", got)
	}
	restoreFeat()
	if got := BridgeFeatures(); len(got) != len(origFeatures) {
		t.Fatalf("BridgeFeatures() after restore len = %d, want %d", len(got), len(origFeatures))
	}

	restoreJournal := SetJournalAccessForTest(func() bool { return true })
	if !JournalAccess() {
		restoreJournal()
		t.Fatal("JournalAccess() = false after true override")
	}
	restoreJournal()
}
