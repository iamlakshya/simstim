package host

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

// TestHostLockdownFailClosedSerialisedAndReportsStoppedUpdates verifies Agy #6,
// Codex #7, and Codex #8.
func TestHostLockdownFailClosedSerialisedAndReportsStoppedUpdates(t *testing.T) {
	home := testhome.TempDir(t, "lkdn-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// 1. Non-ErrNotExist read failure fails closed (true) instead of false.
	if err := SetHostLockdown(true); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		p := paths.LockdownFile()
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
		if !HostLockdownEnabled() {
			t.Fatal("HostLockdownEnabled() = false on unreadable lockdown.json, want true (fail closed)")
		}
		if _, err := hostLockdownState(); err == nil {
			t.Fatal("hostLockdownState() returned nil error on unreadable lockdown.json")
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 2. ApplyHostLockdown reports updated stopped walled session IDs in res.Updated
	// and serialises behind lockHostLockdown.
	const id = "lkst2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "stopped-walled",
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, Preset: "balanced"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	unlock, err := lockHostLockdown()
	if err != nil {
		t.Fatal(err)
	}
	applyDone := make(chan struct{})
	var res api.PolicyLockdownResult
	var applyErr error
	go func() {
		defer close(applyDone)
		res, applyErr = ApplyHostLockdown(true)
	}()
	select {
	case <-applyDone:
		unlock()
		t.Fatal("ApplyHostLockdown bypassed host lockdown lock")
	case <-time.After(60 * time.Millisecond):
	}
	unlock()
	select {
	case <-applyDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ApplyHostLockdown did not complete after releasing lock")
	}
	if applyErr != nil {
		t.Fatalf("ApplyHostLockdown: %v", applyErr)
	}
	if !slices.Contains(res.Updated, id) {
		t.Fatalf("ApplyHostLockdown Updated = %v, want stopped session %s", res.Updated, id)
	}

	// 3. cloneLayers deep-clones nested pointers/slices/maps without dropping data.
	lan := true
	budget := int64(42)
	orig := []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{Preset: "balanced", Env: map[string]string{"A": "1"}, Host: []string{"h1"}},
		Network: &api.LayerNetwork{Allow: []string{"a.example"}, LAN: &lan, ModelBudget: &budget, ModelTools: map[string][]string{"m": {"t1"}}},
	}}
	cp := cloneLayers(orig)
	*cp[0].Network.LAN = false
	cp[0].Network.ModelTools["m"][0] = "mutated"
	cp[0].Sandbox.Env["A"] = "2"
	if !*orig[0].Network.LAN || orig[0].Network.ModelTools["m"][0] != "t1" || orig[0].Sandbox.Env["A"] != "1" {
		t.Fatal("cloneLayers aliased mutable nested state")
	}
}

// TestResumeAndRewindCheckDrainBeforeStoppingOrMutating verifies Agy #4.
func TestResumeAndRewindCheckDrainBeforeStoppingOrMutating(t *testing.T) {
	home := testhome.TempDir(t, "drnr-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	if err := writeDrainMark("maintenance"); err != nil {
		t.Fatal(err)
	}

	// 1. Resume refuses a draining walled session before mutating mirror-home.
	const resID = "drsr2345"
	resM := &Manifest{
		Schema: 1,
		ID:     resID,
		Name:   "draining-resume",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := resM.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := saveMirrorHomeFiles(resID, []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"orig":true}`)}}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := Resume(api.ResumeArgs{
		ID:            resID,
		RefreshMirror: true,
		HomeFiles:     []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"new":true}`)}},
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "draining" {
		t.Fatalf("Resume on draining host = %v, want draining", err)
	}
	loaded, err := LoadMirrorHomeFiles(resID)
	if err != nil || len(loaded) != 1 || !strings.Contains(string(loaded[0].Data), `"orig":true`) {
		t.Fatalf("mirror-home was mutated before drain check: %+v (%v)", loaded, err)
	}

	// 2. Rewind refuses a draining microVM before stopping it or touching disk.img.
	const rwID = "drwr2345"
	rwM := &Manifest{
		Schema: 1,
		ID:     rwID,
		Name:   "draining-rewind",
		Cwd:    "/work",
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status: Status{State: StateWorking},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := rwM.Save(); err != nil {
		t.Fatal(err)
	}
	sock := paths.Socket(rwID)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	stopCalled := false
	oldProbe := checkpointProbeReflink
	checkpointProbeReflink = func(string) (bool, string) { return true, "" }
	t.Cleanup(func() { checkpointProbeReflink = oldProbe })
	oldStop := checkpointStopHolder
	checkpointStopHolder = func(string, *Manifest) (bool, error) {
		stopCalled = true
		return true, nil
	}
	t.Cleanup(func() { checkpointStopHolder = oldStop })

	_, err = Rewind(api.RewindArgs{ID: rwID, Index: 1})
	if !errors.As(err, &pe) || pe.Code != "draining" {
		t.Fatalf("Rewind on draining host = %v, want draining", err)
	}
	if stopCalled {
		t.Fatal("Rewind stopped the live sandbox before enforcing host drain")
	}
}

// TestStopUnitCLIReturnsErrorWhenShowFails verifies Codex #9.
func TestStopUnitCLIReturnsErrorWhenShowFails(t *testing.T) {
	oldTimeout := stopUnitPollTimeout
	stopUnitPollTimeout = 120 * time.Millisecond
	t.Cleanup(func() { stopUnitPollTimeout = oldTimeout })

	oldSys := systemctl
	calls := 0
	systemctl = func(_ context.Context, _ ...string) ([]byte, error) {
		calls++
		return nil, errors.New("dbus unavailable")
	}
	t.Cleanup(func() { systemctl = oldSys })

	err := stopUnitCLI(context.Background(), "s-fail.service")
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "stop_failed" {
		t.Fatalf("stopUnitCLI(failing systemctl) = %v, want stop_failed", err)
	}
	if calls < 3 {
		t.Fatalf("stopUnitCLI exited after only %d calls without retrying show", calls)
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
}

// TestStartAgainCleansUpOnDeliverSecretsFailure verifies Agy #5 / Codex #10.
func TestStartAgainCleansUpOnDeliverSecretsFailure(t *testing.T) {
	home := testhome.TempDir(t, "sags-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	oldStartSup := startSupervisor
	startSupervisor = func(*Manifest) error { return nil }
	t.Cleanup(func() { startSupervisor = oldStartSup })

	const id = "sags2345"
	m := &Manifest{
		Schema:  1,
		ID:      id,
		Name:    "secret-fail",
		Cwd:     home,
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Secrets: []string{"API_KEY"},
		Status:  Status{State: StateStopped},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	_, _, err := startAgain(m, again{
		label:   resumedLabel,
		reason:  "test resume",
		secrets: map[string]api.Secret{"API_KEY": "secret-val"},
	})
	if err == nil {
		t.Fatal("expected deliverSecrets error, got nil")
	}
	reloaded, lerr := LoadManifest(id)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if reloaded.Status.State == StateStarting {
		t.Fatalf("manifest stayed in StateStarting after deliverSecrets failure (reservation leaked): %+v", reloaded.Status)
	}
}

// TestInstallRestoreUnitAndCleanupPrepareUseSeamAndXDG verifies Agy #14 / Codex #19
// and Agy #20 (waitPrepareBoot fails fast on corrupt manifest).
func TestInstallRestoreUnitAndCleanupPrepareUseSeamAndXDG(t *testing.T) {
	home := testhome.TempDir(t, "rstu-")
	xdgCfg := filepath.Join(home, "xdg-cfg")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSys := filepath.Join(binDir, "systemctl")
	if err := os.WriteFile(fakeSys, []byte("#!/bin/sh\necho running\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var calls [][]string
	var sawDeadlines []bool
	failReload := true
	oldSys := systemctl
	systemctl = func(ctx context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		_, ok := ctx.Deadline()
		sawDeadlines = append(sawDeadlines, ok)
		if failReload && len(args) > 0 && args[0] == "daemon-reload" {
			return []byte("reload boom"), errors.New("exit 1")
		}
		return nil, nil
	}
	t.Cleanup(func() { systemctl = oldSys })

	// 1. daemon-reload error must fail InstallRestoreUnit cleanly and write under XDG_CONFIG_HOME.
	chk := InstallRestoreUnit()
	if chk.OK || !strings.Contains(chk.Detail, "reload boom") {
		t.Fatalf("InstallRestoreUnit(reload err) = %+v, want failure mentioning reload boom", chk)
	}
	wantUnitPath := filepath.Join(xdgCfg, "systemd", "user", restoreUnit())
	if _, err := os.Stat(wantUnitPath); err != nil {
		t.Fatalf("restore unit not written under XDG_CONFIG_HOME (%s): %v", wantUnitPath, err)
	}
	if len(sawDeadlines) == 0 || !sawDeadlines[0] {
		t.Fatalf("InstallRestoreUnit did not pass bounded deadline context to systemctl: %v", sawDeadlines)
	}

	// 2. cleanupPrepareSession routes stop through systemctl seam.
	calls = nil
	cleanupPrepareSession("prpc2345")
	foundStop := false
	for _, c := range calls {
		if len(c) == 2 && c[0] == "stop" && c[1] == UnitName("prpc2345") {
			foundStop = true
		}
	}
	if !foundStop {
		t.Fatalf("cleanupPrepareSession did not invoke systemctl stop seam: %v", calls)
	}

	// 3. waitPrepareBoot fails fast on corrupt manifest instead of waiting 60s (Agy #20).
	const badID = "prpb2345"
	mp := paths.Manifest(badID)
	if err := os.MkdirAll(filepath.Dir(mp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := waitPrepareBoot(ctx, badID)
	if err == nil || !strings.Contains(err.Error(), "manifest unreadable") {
		t.Fatalf("waitPrepareBoot(corrupt) = %v, want manifest unreadable error", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("waitPrepareBoot took %v on corrupt manifest, want fast failure", elapsed)
	}
}

func TestProcessIsZombie(t *testing.T) {
	fakeProc := t.TempDir()
	oldProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = oldProc })

	cases := []struct {
		pid  int
		stat string
		want bool
	}{
		{pid: 101, stat: "101 (host-helper) Z 1 101 101 0 -1\n", want: true},
		{pid: 102, stat: "102 (proc (with) parens) X 1 102 102 0 -1\n", want: true},
		{pid: 103, stat: "103 (host-helper) S 1 103 103 0 -1\n", want: false},
		{pid: 104, stat: "malformed", want: false},
	}
	for _, tc := range cases {
		dir := filepath.Join(fakeProc, strconv.Itoa(tc.pid))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(tc.stat), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := processIsZombie(tc.pid); got != tc.want {
			t.Errorf("processIsZombie(%d) for %q = %v, want %v", tc.pid, tc.stat, got, tc.want)
		}
	}
	if processIsZombie(0) || processIsZombie(999999) {
		t.Fatal("processIsZombie returned true for invalid or missing pid")
	}
}
