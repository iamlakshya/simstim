package host

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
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
	if _, err := saveMirrorHomeFiles(id, []api.HomeFile{{RelPath: ".claude/settings.json", Data: []byte(`{"orig":true}`)}}, nil); err != nil {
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
