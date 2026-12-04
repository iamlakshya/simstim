package host

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func setupRewindHostEnv(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func saveMicroVMFixture(t *testing.T, id string, keep int, agentID string, pulled []string) *Manifest {
	t.Helper()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	k := keep
	m := &Manifest{
		Schema:   1,
		ID:       id,
		Name:     "vm-app",
		HostName: "box",
		Agent:    AgentInfo{Kind: "claude", Argv: []string{"claude"}, AgentSessionID: agentID, IDSource: "hook"},
		Cwd:      "/work/app",
		Limits:   Limits{DiskMax: 10 << 30},
		Status:   Status{State: StateStopped, Since: time.Now().UTC()},
		Pulled:   pulled,
		Wall: &WallRecord{
			Level:       api.LevelMicroVM,
			Driver:      chv.DriverName,
			Checkpoints: &k,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	return m
}

func writeFakeCheckpoint(t *testing.T, id, name string, at time.Time, diskContent string, agentID string, refs map[string]string) {
	t.Helper()
	if err := paths.EnsurePrivateDir(paths.CheckpointsDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CheckpointDiskPath(id, name), []byte(diskContent), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := CheckpointRecord{
		Name:      name,
		CreatedAt: at,
		Refs:      refs,
		AgentSessions: map[string]CheckpointAgentState{
			id: {AgentSessionID: agentID, IDSource: "hook"},
		},
	}
	if err := WriteCheckpointRecord(CheckpointJSONPath(id, name), rec); err != nil {
		t.Fatal(err)
	}
}

func TestRewindErrorsWhenOffOrUnknown(t *testing.T) {
	setupRewindHostEnv(t)

	// Non-microvm session -> rewind_off.
	procID := "abcd2345"
	_ = paths.EnsurePrivateDir(paths.SessionDir(procID))
	pm := &Manifest{
		Schema: 1, ID: procID, Name: "proc-app",
		Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := ListCheckpoints(api.CheckpointsArgs{ID: procID}); err == nil {
		t.Fatal("expected rewind_off on process wall")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "rewind_off" {
			t.Fatalf("process wall err = %v, want rewind_off", err)
		}
	}

	// Microvm on ext4 (reflink unsupported) -> rewind_off naming filesystem.
	vmID := "efgh2345"
	saveMicroVMFixture(t, vmID, 10, "conv-1", nil)
	oldProbe := checkpointProbeReflink
	checkpointProbeReflink = func(string) (bool, string) { return false, "ext4" }
	t.Cleanup(func() { checkpointProbeReflink = oldProbe })

	_, err := ListCheckpoints(api.CheckpointsArgs{ID: vmID})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "rewind_off" || !strings.Contains(pe.Message, "ext4 cannot clone files") || !strings.Contains(pe.Hint, "host show box") {
		t.Fatalf("ext4 err = %+v, want rewind_off with ext4 & host show box", err)
	}

	// Microvm with sandbox.checkpoints = 0 -> rewind_off.
	offID := "jkmn2345"
	saveMicroVMFixture(t, offID, 0, "conv-1", nil)
	checkpointProbeReflink = func(string) (bool, string) { return true, "xfs" }
	_, err = ListCheckpoints(api.CheckpointsArgs{ID: offID})
	if !errors.As(err, &pe) || pe.Code != "rewind_off" {
		t.Fatalf("checkpoints=0 err = %+v, want rewind_off", err)
	}

	// Unknown checkpoint index -> rewind_unknown.
	_, err = Rewind(api.RewindArgs{ID: vmID, Index: 5})
	if !errors.As(err, &pe) || pe.Code != "rewind_unknown" || !strings.Contains(pe.Message, "has no checkpoint 5: it keeps 0") {
		t.Fatalf("unknown index err = %+v, want rewind_unknown", err)
	}

	// OwnAccount microvm probes the slot vms directory rather than $HOME (Agy #3).
	ownID := "owna2345"
	ownM := saveMicroVMFixture(t, ownID, 10, "conv-own", nil)
	ownM.Wall.OwnAccount = true
	if err := ownM.Save(); err != nil {
		t.Fatal(err)
	}
	slotVMs := t.TempDir()
	slotDir := filepath.Join(slotVMs, ownID)
	if err := os.MkdirAll(slotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetSlotVMsDirForTest(slotVMs))
	var probedDir string
	checkpointProbeReflink = func(dir string) (bool, string) {
		probedDir = dir
		if dir == slotDir {
			return true, "xfs"
		}
		return false, "ext4"
	}
	if _, err := ListCheckpoints(api.CheckpointsArgs{ID: ownID}); err != nil {
		t.Fatalf("ListCheckpoints(OwnAccount) failed: %v (probedDir=%q, want %q)", err, probedDir, slotDir)
	}
	if probedDir != slotDir {
		t.Fatalf("ListCheckpoints(OwnAccount) probed %q, want %q", probedDir, slotDir)
	}
}

func TestRewindToOldestWhenFullPreservesPulledRestoresAgentIDAndUndoes(t *testing.T) {
	setupRewindHostEnv(t)

	id := "pqrs2345"
	pulled := []string{strings.Repeat("9", 40)}
	m := saveMicroVMFixture(t, id, 2, "conv-current", pulled)
	m.LastRefs = map[string]string{"main": strings.Repeat("c", 40)}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SessionDisk(id), []byte("disk-current"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Child session in same sandbox also has its AgentSessionID restored.
	childID := "tuvw2345"
	_ = paths.EnsurePrivateDir(paths.SessionDir(childID))
	cm := &Manifest{
		Schema: 1, ID: childID, Name: "vm-child", SandboxOf: id,
		Agent: AgentInfo{Kind: "codex", AgentSessionID: "child-current", IDSource: "hook"},
		Wall:  &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}

	// Two checkpoints fill the keep=2 quota. Rewinding to #2 (the OLDEST)
	// must NOT delete #2 during step 3's pre-rewind clone!
	t1 := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 29, 9, 5, 0, 0, time.UTC)
	cpOld := t1.Format(api.CheckpointTimeFormat)
	cpMid := t2.Format(api.CheckpointTimeFormat)

	writeFakeCheckpoint(t, id, cpOld, t1, "disk-old", "conv-old", map[string]string{"main": strings.Repeat("a", 40)})
	// Record child agent ID in cpOld too.
	recOld, _ := LoadCheckpoints(id)
	recOld[0].AgentSessions[childID] = CheckpointAgentState{AgentSessionID: "child-old", IDSource: "hook"}
	if err := WriteCheckpointRecord(CheckpointJSONPath(id, cpOld), recOld[0]); err != nil {
		t.Fatal(err)
	}
	writeFakeCheckpoint(t, id, cpMid, t2, "disk-mid", "conv-mid", map[string]string{"main": strings.Repeat("b", 40)})

	// Wire fake reflink, clock and startAgain hooks.
	curTime := time.Date(2026, 11, 29, 9, 10, 0, 0, time.UTC)
	oldProbe := checkpointProbeReflink
	oldClone := checkpointCloneFile
	oldStart := checkpointStartAgain
	oldClock := checkpointClock
	t.Cleanup(func() {
		checkpointProbeReflink = oldProbe
		checkpointCloneFile = oldClone
		checkpointStartAgain = oldStart
		checkpointClock = oldClock
	})

	checkpointProbeReflink = func(string) (bool, string) { return true, "xfs" }
	checkpointCloneFile = func(dst, src string) (bool, error) {
		b, err := os.ReadFile(src)
		if err != nil {
			return false, err
		}
		return true, os.WriteFile(dst, b, 0o600)
	}
	checkpointClock = func() time.Time { return curTime }

	var startedIDs []string
	checkpointStartAgain = func(mm *Manifest, _ again) ([]string, string, error) {
		startedIDs = append(startedIDs, mm.Agent.AgentSessionID)
		return mm.Agent.Argv, "resumed", nil
	}

	// Rewind to checkpoint #2 (oldest, while count is full at keep=2).
	res, err := Rewind(api.RewindArgs{ID: id, Index: 2})
	if err != nil {
		t.Fatalf("Rewind #2 failed: %v", err)
	}
	if res.Checkpoint != cpOld {
		t.Errorf("res.Checkpoint = %q, want %q", res.Checkpoint, cpOld)
	}
	if gotDisk, _ := os.ReadFile(paths.SessionDisk(id)); string(gotDisk) != "disk-old" {
		t.Fatalf("disk.img after rewind = %q, want disk-old", gotDisk)
	}
	if len(startedIDs) != 1 || startedIDs[0] != "conv-old" {
		t.Fatalf("startAgain received AgentSessionIDs %v, want [conv-old]", startedIDs)
	}
	reloaded, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Agent.AgentSessionID != "conv-old" {
		t.Errorf("manifest AgentSessionID = %q, want conv-old", reloaded.Agent.AgentSessionID)
	}
	if len(reloaded.Pulled) != 1 || reloaded.Pulled[0] != pulled[0] {
		t.Errorf("Manifest.Pulled was altered: %v, want %v", reloaded.Pulled, pulled)
	}
	reloadedChild, err := LoadManifest(childID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedChild.Agent.AgentSessionID != "child-old" {
		t.Errorf("child AgentSessionID = %q, want child-old", reloadedChild.Agent.AgentSessionID)
	}

	// Checkpoints pruned back to keep=2 with pre-rewind checkpoint at #1.
	afterList, err := ListCheckpoints(api.CheckpointsArgs{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	if len(afterList.Checkpoints) != 2 || afterList.Checkpoints[0].Name != res.PreRewind {
		t.Fatalf("checkpoints after rewind = %+v, want len=2 with #1=%s", afterList.Checkpoints, res.PreRewind)
	}

	// Verify audit.jsonl recorded the rewind.
	audBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil || !strings.Contains(string(audBytes), `"event":"rewind"`) {
		t.Errorf("audit.jsonl missing rewind entry: err=%v\n%s", err, audBytes)
	}

	// Undo the rewind with `rewind <session> 1`!
	curTime = curTime.Add(time.Minute)
	undoRes, err := Rewind(api.RewindArgs{ID: id, Index: 1})
	if err != nil {
		t.Fatalf("undo Rewind #1 failed: %v", err)
	}
	if undoRes.Checkpoint != res.PreRewind {
		t.Errorf("undo checkpoint = %q, want %q", undoRes.Checkpoint, res.PreRewind)
	}
	if gotDisk, _ := os.ReadFile(paths.SessionDisk(id)); string(gotDisk) != "disk-current" {
		t.Fatalf("disk.img after undo = %q, want disk-current", gotDisk)
	}
	if len(startedIDs) != 2 || startedIDs[1] != "conv-current" {
		t.Fatalf("undo startAgain AgentSessionIDs = %v, want second conv-current", startedIDs)
	}
}
