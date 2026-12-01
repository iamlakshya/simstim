package host

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

// TestBuildManifestMatchesIdentityNameAndHolderRequestMarshalError verifies
// Codex #14 (session name resolved once before worktree creation) and Agy #7
// (HolderRequest surfaces json.Marshal error; List skips invalid session dirs).
func TestBuildManifestMatchesIdentityNameAndHolderRequestMarshalError(t *testing.T) {
	home := testhome.TempDir(t, "opsn-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	// 1. Unnamed worktree session: env SANDBOX and Manifest.Name/SandboxName match.
	origCwd := filepath.Join(home, "myrepo")
	wtCwd := filepath.Join(home, "worktrees", "myrepo", "myrepo-abcd2345")
	const id = "abcd2345"
	name := folderName(origCwd)
	env := applyUserAndIdentityEnv(nil, nil, id, "box", "shell", name, false)
	m := buildManifest(NewArgs{}, id, name, wtCwd, "shell", []string{"/bin/sh"}, env, "xterm-256color", nil, &GitInfo{Worktree: wtCwd}, sessionHooks{}, agents.Agent{}, false, false, nil, "")
	if m.Name != "myrepo" || m.SandboxName != "myrepo" {
		t.Fatalf("Manifest Name/SandboxName = (%q, %q), want (myrepo, myrepo)", m.Name, m.SandboxName)
	}
	if got := envValue(m.Env, brand.EnvPrefix()+"SANDBOX"); got != m.Name {
		t.Fatalf("SANDBOX env = %q, want %q", got, m.Name)
	}

	// 2. HolderRequest returns marshal error instead of sending empty args.
	_, err := HolderRequest(id, "test", make(chan int), time.Second)
	if err == nil || !strings.Contains(err.Error(), "encode test args") {
		t.Fatalf("HolderRequest(unmarshalable) = %v, want encode args error", err)
	}

	// 3. List filters invalid subdirectories and succeeds with bounded workers.
	if err := os.MkdirAll(filepath.Join(paths.SessionsDir(), "not-valid-id"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&Manifest{Schema: 1, ID: id, Name: "valid-one"}).Save(); err != nil {
		t.Fatal(err)
	}
	list, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("List() = %+v, want only %s", list, id)
	}
}

// TestPickPumpDeadlinesEOFFlushAndMalformedError verifies Agy #16, Codex #15,
// and Codex #16.
func TestPickPumpDeadlinesEOFFlushAndMalformedError(t *testing.T) {
	t.Run("hello_deadline", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		// Read THello and stall without replying.
		go func() {
			_, _ = proto.Read(bufio.NewReader(holder))
		}()
		p := &pickPump{
			conn:         conn,
			out:          &syncBuffer{},
			size:         func() (int, int) { return 80, 24 },
			helloTimeout: 80 * time.Millisecond,
		}
		start := time.Now()
		_, err := p.run("s1", make(chan []byte))
		if err == nil {
			t.Fatal("expected hello timeout error, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("pickPump.hello stalled for %v despite helloTimeout", elapsed)
		}
	})

	t.Run("eof_flushes_pending_filter_bytes", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		got, _ := fakeHolder(t, holder, proto.Attached{Session: "s1", Mode: "full"})
		p := &pickPump{
			conn: conn,
			out:  &syncBuffer{},
			size: func() (int, int) { return 80, 24 },
		}
		input := make(chan []byte, 2)
		// Unfinished CSI sequence followed immediately by EOF must be flushed byte-exact.
		input <- []byte{0x1b, '['}
		close(input)
		if _, err := p.run("s1", input); err != nil {
			t.Fatalf("pickPump.run on EOF: %v", err)
		}
		f := expectFrame(t, got, proto.TInput)
		if string(f.Payload) != "\x1b[" {
			t.Fatalf("flushed bytes = %q, want %q", f.Payload, "\x1b[")
		}
	})

	t.Run("malformed_terror_fallback", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		fakeHolder(t, holder, proto.Attached{Session: "s1", Mode: "full"},
			proto.Frame{Type: proto.TError, Payload: []byte("{not-json")})
		p := &pickPump{
			conn: conn,
			out:  &syncBuffer{},
			size: func() (int, int) { return 80, 24 },
		}
		_, err := p.run("s1", make(chan []byte))
		if err == nil || !strings.Contains(err.Error(), "malformed error") {
			t.Fatalf("pickPump(malformed TError) = %v, want non-empty malformed error", err)
		}
	})

	t.Run("write_deadline_breaks_stalled_holder", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		// Complete handshake + TAttach, then stop reading from holder so
		// synchronous net.Pipe writes block until writeTimeout fires.
		ready := make(chan struct{})
		go func() {
			r, w := bufio.NewReader(holder), proto.NewWriter(holder)
			if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
				return
			}
			_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "holder"})
			if f, err := proto.Read(r); err != nil || f.Type != proto.TAttach {
				return
			}
			_ = w.WriteJSON(proto.TAttached, proto.Attached{Session: "s1", Mode: "full"})
			close(ready)
			// Intentionally stop reading from holder.
			time.Sleep(time.Second)
		}()
		p := &pickPump{
			conn:         conn,
			out:          &syncBuffer{},
			size:         func() (int, int) { return 80, 24 },
			writeTimeout: 80 * time.Millisecond,
		}
		input := make(chan []byte, 1)
		done := make(chan error, 1)
		go func() {
			_, err := p.run("s1", input)
			done <- err
		}()
		<-ready
		input <- []byte("hello")
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected write timeout error on stalled holder, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("pickPump hung on stalled socket write despite writeTimeout")
		}
	})
}

// TestMemoryCurrentPortsAndSameHelperUseInjectedRoots verifies Agy #17.
func TestMemoryCurrentPortsAndSameHelperUseInjectedRoots(t *testing.T) {
	home := testhome.TempDir(t, "root-")
	fakeCgroup := filepath.Join(home, "cgroup")
	fakeProc := filepath.Join(home, "proc")

	oldCG, oldProc := cgroupRoot, procRoot
	cgroupRoot, procRoot = fakeCgroup, fakeProc
	t.Cleanup(func() { cgroupRoot, procRoot = oldCG, oldProc })

	// 1. memoryCurrent reads from cgroupRoot via sliceCgroup().
	unitDirPath := filepath.Join(sliceCgroup(), "test-unit.service")
	if err := os.MkdirAll(unitDirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDirPath, "memory.current"), []byte("123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := memoryCurrent("test-unit.service"); got != 123456 {
		t.Fatalf("memoryCurrent = %d, want 123456 from fake cgroupRoot", got)
	}

	// 2. sessionPIDs reads cgroup.procs from cgroupRoot rather than /sys/fs/cgroup.
	relCG := "/user.slice/custom"
	if err := os.MkdirAll(filepath.Join(fakeProc, "self"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "self", "cgroup"), []byte("0::"+relCG+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fakeCgroup, relCG), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeCgroup, relCG, "cgroup.procs"), []byte("4242\n"+strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pids := sessionPIDs(true, 0)
	if len(pids) != 1 || pids[0] != 4242 {
		t.Fatalf("sessionPIDs = %v, want [4242] from fake cgroupRoot", pids)
	}

	// 3. sameHelperExecutable reads from procRoot rather than /proc.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidDir := filepath.Join(fakeProc, "987654")
	if err := os.MkdirAll(pidDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selfExe, filepath.Join(pidDir, "exe")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if !sameHelperExecutable(987654) {
		t.Fatal("sameHelperExecutable did not consult injected procRoot")
	}
}

// TestCgroupNamespacesChecksManagerAliveAfterReadlink verifies Agy #18.
func TestCgroupNamespacesChecksManagerAliveAfterReadlink(t *testing.T) {
	home := testhome.TempDir(t, "cgns-")
	fakeProc := filepath.Join(home, "proc")
	for _, sub := range []string{filepath.Join("self", "ns"), filepath.Join("4321", "ns")} {
		if err := os.MkdirAll(filepath.Join(fakeProc, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("cgroup:[10]", filepath.Join(fakeProc, "self", "ns", "cgroup")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink("cgroup:[10]", filepath.Join(fakeProc, "4321", "ns", "cgroup")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	// Listen on a fake systemd private socket under XDG_RUNTIME_DIR.
	runDir := filepath.Join(home, "run")
	sockPath := filepath.Join(runDir, "systemd", "private")
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			_ = c.Close()
		}
	}()

	oldProc, oldReadPeer, oldSock := procRoot, readPeer, systemdPrivateSocket
	procRoot = fakeProc
	systemdPrivateSocket = func() string { return sockPath }
	readPeer = func(net.Conn) (peer, error) {
		return peer{pid: 4321, alive: func() bool { return false }}, nil
	}
	t.Cleanup(func() {
		procRoot, readPeer, systemdPrivateSocket = oldProc, oldReadPeer, oldSock
	})

	_, _, err = CgroupNamespaces()
	if err == nil || !strings.Contains(err.Error(), "user manager exited") {
		t.Fatalf("CgroupNamespaces(dead peer) = %v, want error on exited user manager", err)
	}
}

// TestNewDiscardsWorktreeWhenDeferredSaveFails verifies Agy #7: when New fails
// after makeWorktree before a manifest exists, the new worktree and branch are
// discarded instead of leaking.
func TestNewDiscardsWorktreeWhenDeferredSaveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses read-only directory permissions")
	}
	home := testhome.TempDir(t, "wtclean-")
	stateDir := filepath.Join(home, "state")
	dataDir := filepath.Join(home, "data")
	runDir := filepath.Join(home, "run")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	repoDir := filepath.Join(home, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-m", "init")

	// Make sessions dir readable (so unusedID succeeds) but unwritable (so
	// saveDeferredSession fails before creating manifest.json).
	sessDir := paths.SessionsDir()
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessDir, 0o700) })

	_, err := New(NewArgs{
		Cwd:        repoDir,
		Argv:       []string{"/bin/sh", "-c", "true"},
		Worktree:   true,
		DeferStart: true,
		Setup:      api.SetupSkip,
	})
	if err == nil {
		t.Fatal("New(DeferStart) with read-only sessions dir succeeded, want error")
	}
	branches := runGit("branch", "--list")
	if branches != "* main" {
		t.Fatalf("leaked branch after failed New: %q, want only \"* main\"", branches)
	}
	wtEntries, _ := os.ReadDir(filepath.Join(WorktreesDir(), "repo"))
	if len(wtEntries) != 0 {
		t.Fatalf("leaked worktree entries after failed New: %v", wtEntries)
	}
}
