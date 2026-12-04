package host

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

// The session's unit stops, and the new holder waits until systemd has let
// go of the unit's name.
func TestStopUnitWaitsForSystemd(t *testing.T) {
	calls := fakeSystemctl(t, "not-found\n", nil)
	stopUnit("s-abc.service")
	want := [][]string{{"stop", "s-abc.service"}, {"show", "s-abc.service", "-p", "LoadState", "--value"}}
	if !slices.EqualFunc(*calls, want, slices.Equal[[]string]) {
		t.Fatalf("systemctl calls = %q, want %q", *calls, want)
	}
}

// Without systemd, a holder that answers neither the kill request nor
// SIGTERM gets SIGKILL. stopHolder returns only once it is gone, so that
// its last save and its removal of the socket cannot follow a new start.
func TestStopHolderWaitsForAStuckHolder(t *testing.T) {
	alertHome(t)
	run := testhome.TempDir(t, "rs")
	t.Setenv("XDG_RUNTIME_DIR", run)
	old := stopWait
	stopWait = 300 * time.Millisecond
	t.Cleanup(func() { stopWait = old })

	// The socket answers, but nothing on it stops, as a hung holder.
	id := "stuck234"
	if err := paths.EnsurePrivateDir(filepath.Dir(paths.Socket(id))); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", paths.Socket(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	hung := exec.Command("/bin/sh", "-c", `trap "" TERM; while :; do sleep 1; done`)
	if err := hung.Start(); err != nil {
		t.Fatal(err)
	}
	pid := hung.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	time.Sleep(100 * time.Millisecond) // for the trap to be set

	stopHolder(id, &Manifest{ID: id, Run: Runtime{HolderPID: pid}})
	if err := syscall.Kill(pid, 0); err == nil {
		t.Error("the stuck holder still runs after stopHolder")
	}
	if _, err := os.Stat(paths.Socket(id)); err == nil {
		t.Error("the stuck holder's socket is still there")
	}
}

func TestStopHolderOpRefusesLiveSocketWithoutUnitOrPIDAndMatchesBinDirHelper(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	oldWait := stopWait
	stopWait = 60 * time.Millisecond
	t.Cleanup(func() { stopWait = oldWait })

	id := "live2345"
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// No unit and no HolderPID while socket stays alive must fail with stop_failed
	// and must not unlink the live socket.
	if err := stopHolderChecked(id, &Manifest{ID: id}); err == nil || !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("stopHolderChecked(live, no unit/pid) = %v, want stop_failed", err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("live socket was unlinked on stop_failed: %v", err)
	}

	// sameHelperExecutable must recognise an older/deleted helper under paths.BinDir().
	fakeProc := t.TempDir()
	oldProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = oldProc })
	pidDir := filepath.Join(fakeProc, "4242")
	if err := os.MkdirAll(pidDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldHelper := filepath.Join(paths.BinDir(), "0.1.0", "helper") + " (deleted)"
	if err := os.Symlink(oldHelper, filepath.Join(pidDir, "exe")); err != nil {
		t.Fatal(err)
	}
	if !sameHelperExecutable(4242) {
		t.Fatal("sameHelperExecutable returned false for deleted older helper under paths.BinDir()")
	}

	// Codex #3: stale HolderPID from another boot, another session, or a non-holder
	// helper subcommand (such as sftp or ssh-exec) must not be signalled.
	if isHolderSubcmdArgv([]string{"helper", "sftp", "dead2345"}, "dead2345") {
		t.Fatal("isHolderSubcmdArgv matched non-holder subcommand sftp")
	}
	if !isHolderSubcmdArgv([]string{"helper", "holder", "dead2345"}, "dead2345") ||
		!isHolderSubcmdArgv([]string{"helper", "supervise", "dead2345"}, "dead2345") {
		t.Fatal("isHolderSubcmdArgv rejected valid holder/supervise argv")
	}
	if runtime.GOOS == "linux" {
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("helper\x00supervise\x00other999\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		if matchesHolderProc(4242, "dead2345", "") {
			t.Fatal("matchesHolderProc matched helper running for a different session ID")
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("helper\x00sftp\x00dead2345\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		if matchesHolderProc(4242, "dead2345", "") {
			t.Fatal("matchesHolderProc matched non-holder helper subcommand sftp")
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("helper\x00holder\x00dead2345\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !matchesHolderProc(4242, "dead2345", "") {
			t.Fatal("matchesHolderProc rejected holder subcommand matching session ID")
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("helper\x00supervise\x00dead2345\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !matchesHolderProc(4242, "dead2345", "") {
			t.Fatal("matchesHolderProc rejected supervise subcommand matching session ID")
		}
	}
	procRoot = oldProc
	unrelated := exec.Command("/bin/sh", "-c", "exec sleep 30")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(unrelated.Process.Pid, syscall.SIGKILL)
		_ = unrelated.Wait()
	})
	if err := stopHolderChecked("dead2345", &Manifest{
		ID: "dead2345",
		Run: Runtime{
			BootID:    "previous-boot-id",
			HolderPID: unrelated.Process.Pid,
		},
	}); err != nil {
		t.Fatalf("stopHolderChecked(previous-boot stale pid): %v", err)
	}
	if err := syscall.Kill(unrelated.Process.Pid, 0); err != nil {
		t.Fatalf("stopHolderChecked killed unrelated process from previous boot: %v", err)
	}
}

func TestResumePreservesMirrorHomeWhenAdmissionRefuses(t *testing.T) {
	home := testhome.TempDir(t, "rsmh-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	oldSelf, oldNS := SelfCgroup, CgroupNamespaces
	SelfCgroup = func() ([]byte, error) { return []byte("0::/user.slice/user-1000.slice/session-1.scope\n"), nil }
	CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })

	oldMem := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 64 << 20 }
	t.Cleanup(func() { admitMemoryLimit = oldMem })

	const id = "rsmh2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "mirror-rollback",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, GitUserName: "Orig"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := saveMirrorHomeFiles(id, []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"orig":true}`)}}); err != nil {
		t.Fatal(err)
	}

	_, err := Resume(api.ResumeArgs{
		ID:            id,
		RefreshMirror: true,
		GitUserName:   "Changed",
		HomeFiles:     []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"new":true}`)}},
	})
	if !isProtoErrorCode(err, api.CodeNoRoom) {
		t.Fatalf("Resume on full host = %v, want no_room", err)
	}
	loaded, err := LoadMirrorHomeFiles(id)
	if err != nil || len(loaded) != 1 || !strings.Contains(string(loaded[0].Data), `"orig":true`) {
		t.Fatalf("mirror-home mutated despite admission refusal: %+v (%v)", loaded, err)
	}
	entries, err := os.ReadDir(paths.SessionDir(id))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mirror-home-tmp-") {
			t.Fatalf("temporary mirror-home staging dir leaked: %s", e.Name())
		}
	}
	reloaded, err := LoadManifest(id)
	if err != nil || reloaded.Wall.GitUserName != "Orig" {
		t.Fatalf("manifest wall mutated despite admission refusal: %+v (%v)", reloaded, err)
	}
}

func TestStartSessionAndStartAgainDoNotClobberEndedManifestUnit(t *testing.T) {
	home := testhome.TempDir(t, "noun-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	oldSup := startSupervisor
	t.Cleanup(func() { startSupervisor = oldSup })
	startSupervisor = func(m *Manifest) error {
		m.Run.Unit = UnitName(m.ID)
		ended := *m
		ended.Run.Unit = ""
		ended.Run.AgentPID = 1234
		ended.Status = Status{State: StateExited, Since: time.Now().UTC(), Source: "exit"}
		return ended.Save()
	}

	m := &Manifest{
		Schema: 1,
		ID:     "noun2345",
		Name:   "fast-exit",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status: Status{State: StateStarting, Since: time.Now().UTC()},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if _, err := startSessionWithNeed(m, nil, nil); err != nil {
		t.Fatalf("startSessionWithNeed: %v", err)
	}
	reloaded, err := LoadManifest(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Run.Unit != "" {
		t.Fatalf("startSessionWithNeed stamped stale Run.Unit %q onto ended manifest", reloaded.Run.Unit)
	}

	if _, _, err := startAgain(reloaded, again{label: resumedLabel, reason: "test"}); err != nil {
		t.Fatalf("startAgain: %v", err)
	}
	reloaded, err = LoadManifest(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Run.Unit != "" {
		t.Fatalf("startAgain stamped stale Run.Unit %q onto ended manifest", reloaded.Run.Unit)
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
	if err := saveMirrorHomeFiles(resID, []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"orig":true}`)}}); err != nil {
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
