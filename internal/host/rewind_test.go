package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func TestRewindPrechecksResumeArgvStopsUnitAndQuotesHostName(t *testing.T) {
	home := testhome.TempDir(t, "rwnd-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	oldSelf, oldNS := SelfCgroup, CgroupNamespaces
	SelfCgroup = func() ([]byte, error) { return []byte("0::/user.slice/user-1000.slice/session-1.scope\n"), nil }
	CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })

	oldProbe := checkpointProbeReflink
	checkpointProbeReflink = func(string) (bool, string) { return true, "" }
	t.Cleanup(func() { checkpointProbeReflink = oldProbe })

	// 1. rewindListHint rejects unsafe HostName and shell-quotes valid host/ID.
	if h := rewindListHint(&Manifest{ID: "rwnd2345", HostName: "bad host; id"}); strings.Contains(h, "bad host") || !strings.Contains(h, "rwnd2345") {
		t.Fatalf("rewindListHint(unsafe host) = %q, want fallback to ID", h)
	}
	if h := rewindListHint(&Manifest{ID: "rwnd2345", HostName: "-evil"}); strings.Contains(h, "-evil") {
		t.Fatalf("rewindListHint(leading dash) = %q, want fallback to ID", h)
	}
	if h := rewindListHint(&Manifest{ID: "rwnd2345", HostName: "box-1.local"}); !strings.Contains(h, "box-1.local/rwnd2345") {
		t.Fatalf("rewindListHint(valid host) = %q, want box-1.local/rwnd2345", h)
	}

	// 2. Rewind pre-checks resumeArgv before calling checkpointStopHolder or touching disk.img.
	const id = "rwnd2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "rewind-danger",
		Cwd:    "/work",
		Agent: AgentInfo{
			Kind: "claude",
			Argv: []string{"claude", "--dangerously-skip-permissions"},
		},
		Run:    Runtime{Unit: UnitName(id)},
		Status: Status{State: StateStopped, Since: time.Now().UTC()},
		Guest:  &GuestClaims{Refs: map[string]string{"main": "pre-rewind-sha"}},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, CheckpointsPaused: "disk", MemoryKept: true},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	cpName, cpTime := NextCheckpointName(id, time.Now().UTC())
	if err := os.MkdirAll(paths.CheckpointsDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CheckpointDiskPath(id, cpName), []byte("old-disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SessionDisk(id), []byte("cur-disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteCheckpointRecord(CheckpointJSONPath(id, cpName), CheckpointRecord{
		Name:      cpName,
		CreatedAt: cpTime,
		Refs:      map[string]string{"main": "target-old-sha"},
	}); err != nil {
		t.Fatal(err)
	}

	stopCalls := 0
	oldStop := checkpointStopHolder
	checkpointStopHolder = func(string, *Manifest) (bool, error) {
		stopCalls++
		return true, nil
	}
	t.Cleanup(func() { checkpointStopHolder = oldStop })

	if _, err := Rewind(api.RewindArgs{ID: id, Name: cpName}); !isProtoErrorCode(err, dangerRefused) {
		t.Fatalf("Rewind(dangerous argv) = %v, want %s", err, dangerRefused)
	}
	if stopCalls != 0 {
		t.Fatalf("Rewind called checkpointStopHolder %d times despite resumeArgv refusal", stopCalls)
	}
	gotDisk, err := os.ReadFile(paths.SessionDisk(id))
	if err != nil || string(gotDisk) != "cur-disk" {
		t.Fatalf("disk.img modified despite resumeArgv refusal: %q (%v)", string(gotDisk), err)
	}

	// 3. Rewind invokes checkpointStopHolder when !alive(id) but m.Run.Unit != "",
	// and preserves pre-rewind Guest.Refs in the saved undo checkpoint (Agy #1).
	m.Agent = AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	oldClone := checkpointCloneFile
	checkpointCloneFile = func(dst, src string) (bool, error) {
		b, err := os.ReadFile(src)
		if err != nil {
			return false, err
		}
		return true, os.WriteFile(dst, b, 0o600)
	}
	t.Cleanup(func() { checkpointCloneFile = oldClone })
	oldStart := checkpointStartAgain
	checkpointStartAgain = func(*Manifest, again) ([]string, string, error) { return []string{"/bin/sh"}, "resumed", nil }
	t.Cleanup(func() { checkpointStartAgain = oldStart })

	res, err := Rewind(api.RewindArgs{ID: id, Name: cpName})
	if err != nil {
		t.Fatalf("Rewind(unit-only non-alive): %v", err)
	}
	if stopCalls != 1 {
		t.Fatalf("checkpointStopHolder calls for unit-only session = %d, want 1", stopCalls)
	}
	recs, err := LoadCheckpoints(id)
	if err != nil {
		t.Fatalf("LoadCheckpoints: %v", err)
	}
	var foundPre bool
	for _, r := range recs {
		if r.Name == res.PreRewind {
			foundPre = true
			if r.Refs["main"] != "pre-rewind-sha" {
				t.Fatalf("pre-rewind checkpoint Refs[main] = %q, want pre-rewind-sha", r.Refs["main"])
			}
		}
	}
	if !foundPre {
		t.Fatalf("pre-rewind checkpoint %q missing from %+v", res.PreRewind, recs)
	}
}

// TestRestoreChildAgentStatesLocksChildAndPropagatesSaveError verifies Codex #13.
func TestRestoreChildAgentStatesLocksChildAndPropagatesSaveError(t *testing.T) {
	home := testhome.TempDir(t, "rwch-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const primaryID = "rwpa2345"
	const childID = "rwca2345"
	cm := &Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "child",
		SandboxOf: primaryID,
		Agent:     AgentInfo{Kind: "claude", AgentSessionID: "old-id"},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}
	target := CheckpointRecord{
		Name: "cp-1",
		AgentSessions: map[string]CheckpointAgentState{
			childID: {AgentSessionID: "restored-id", IDSource: "hook"},
		},
	}

	unlock, err := LockSession(childID)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- restoreChildAgentStates(primaryID, target)
	}()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("restoreChildAgentStates bypassed child op.lock: err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("restoreChildAgentStates after unlock: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restoreChildAgentStates did not complete after releasing child lock")
	}
	reloaded, err := LoadManifest(childID)
	if err != nil || reloaded.Agent.AgentSessionID != "restored-id" {
		t.Fatalf("reloaded child = (%+v, %v), want AgentSessionID=restored-id", reloaded, err)
	}

	// Corrupt sibling manifest must fail snapshotSandboxAgentStates and
	// restoreChildAgentStates instead of being silently dropped (Agy #7).
	const badID = "rwbd2345"
	if err := os.MkdirAll(paths.SessionDir(badID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(badID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotSandboxAgentStates(&Manifest{ID: primaryID}); err == nil {
		t.Fatal("snapshotSandboxAgentStates swallowed corrupt manifest error")
	}
	if err := restoreChildAgentStates(primaryID, target); err == nil {
		t.Fatal("restoreChildAgentStates swallowed corrupt manifest error")
	}
}
