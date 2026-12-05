//go:build linux || darwin

package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func writeStubGuestHolder(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 1 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pid file %s", path)
	return 0
}

func TestShutdownWaitsForAndStopsInFlightStartHolder(t *testing.T) {
	// prepareFirstSessionEnv updates process HOME; preserve the test process's HOME.
	t.Setenv("HOME", os.Getenv("HOME"))
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	home := filepath.Join(tmp, "home")
	for _, d := range []string{runDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pidFile := filepath.Join(tmp, "holder.pid")
	stub := writeStubGuestHolder(t, tmp, "stub-holder", `#!/bin/sh
echo $$ > "`+pidFile+`"
# Delay emitting started so shutdown races while startHolder is in flight.
sleep 0.25
printf '{"type":"started","holder_pid":%d,"agent_pid":%d,"cols":80,"rows":24}\n' "$$" "$$" >&3
exec sleep 30
`)
	t.Setenv(brand.Env("GUEST_HELPER"), stub)

	r := &runner{
		runDir:         runDir,
		holders:        map[string]*managedHolder{},
		managed:        map[int]struct{}{},
		execs:          map[string]*pendingExec{},
		freezer:        newFSFreezer(RunOptions{}),
		shutdownDone:   make(chan struct{}),
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}

	startReplied := make(chan struct{})
	startErrCh := make(chan error, 1)
	go func() {
		_, perr := r.startHolder(context.Background(), StartReq{
			Session: "inflight1",
			Agent:   "shell",
			Argv:    []string{"/bin/sh"},
			Cwd:     tmp,
			Env:     []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
		}, startReplied)
		close(startReplied)
		if perr != nil {
			startErrCh <- os.ErrProcessDone
		} else {
			startErrCh <- nil
		}
	}()

	// Wait until the stub holder process has actually been spawned by startHolder.
	pid := waitForPIDFile(t, pidFile, 3*time.Second)

	// Trigger shutdown while startHolder is still awaiting the started event.
	r.shutdown(300 * time.Millisecond)

	// Ensure startHolder failed and did not register a live holder after shutdown.
	select {
	case err := <-startErrCh:
		if err == nil {
			t.Errorf("startHolder succeeded despite concurrent shutdown")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("startHolder did not exit after shutdown")
	}

	r.mu.Lock()
	remaining := len(r.holders)
	r.mu.Unlock()
	if remaining != 0 {
		t.Errorf("r.holders has %d entries after shutdown, want 0", remaining)
	}

	// Poll briefly for kernel process teardown after cmd.Wait().
	alive := true
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			alive = false
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if alive {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("in-flight holder pid %d remained alive after r.shutdown returned", pid)
	}
}

func TestSpawnAfterKillSessionPreservesInitStateAndRejectsDuplicate(t *testing.T) {
	// prepareFirstSessionEnv updates process HOME; preserve the test process's HOME.
	t.Setenv("HOME", os.Getenv("HOME"))
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	home := filepath.Join(tmp, "home")
	for _, d := range []string{runDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	recordDir := filepath.Join(tmp, "records")
	if err := os.MkdirAll(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Stub records stdin config JSON + GUEST_SOCKET env per session, emits started, then waits.
	stub := writeStubGuestHolder(t, tmp, "stub-holder", `#!/bin/sh
sess="$2"
cat > "`+recordDir+`/${sess}.cfg"
printf '%s\n' "$`+brand.Env("GUEST_SOCKET")+`" > "`+recordDir+`/${sess}.sock"
printf '{"type":"started","holder_pid":%d,"agent_pid":%d,"cols":80,"rows":24}\n' "$$" "$$" >&3
trap 'exit 0' TERM INT
while true; do sleep 0.05; done
`)
	t.Setenv(brand.Env("GUEST_HELPER"), stub)

	r := &runner{
		runDir:         runDir,
		holders:        map[string]*managedHolder{},
		managed:        map[int]struct{}{},
		execs:          map[string]*pendingExec{},
		freezer:        newFSFreezer(RunOptions{}),
		shutdownDone:   make(chan struct{}),
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}
	defer r.shutdown(time.Second)

	replied1 := make(chan struct{})
	_, perr := r.startHolder(context.Background(), StartReq{
		Session:        "sess1111",
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Cwd:            tmp,
		WorkspaceGuest: "/work/repo",
		Keep:           []string{".bash_history"},
		CacheDirs:      []string{".cache/pip"},
		Env:            []string{"HOME=" + home, "PATH=/usr/bin:/bin", "BASE_MARKER=kept"},
	}, replied1)
	close(replied1)
	if perr != nil {
		t.Fatalf("first startHolder failed: %+v", perr)
	}

	// Duplicate session ID must be rejected without overwriting active holder.
	r.mu.Lock()
	origHolder := r.holders["sess1111"]
	r.mu.Unlock()
	repliedDup := make(chan struct{})
	_, dupErr := r.startHolder(context.Background(), StartReq{
		Session: "sess1111",
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
		Cwd:     tmp,
	}, repliedDup)
	close(repliedDup)
	if dupErr == nil {
		t.Fatalf("duplicate startHolder for sess1111 unexpectedly succeeded")
	}
	r.mu.Lock()
	afterDupHolder := r.holders["sess1111"]
	r.mu.Unlock()
	if afterDupHolder != origHolder {
		t.Fatalf("duplicate startHolder replaced active holder entry")
	}

	// Kill the initial holder so len(r.holders) drops to 0.
	r.killHolder(KillSessionReq{Session: "sess1111", GraceMS: 1000})

	// Spawning a second session must NOT re-run first-session initialisation or
	// wipe r.baseEnv, r.keepFiles, r.cacheDirs, r.workspaceGuest, or reuse holder.sock.
	replied2 := make(chan struct{})
	_, spawnErr := r.spawnHolder(context.Background(), SpawnReq{
		Session: "sess2222",
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
		Env:     []string{"CHILD_ONLY=1"},
	}, replied2)
	close(replied2)
	if spawnErr != nil {
		t.Fatalf("spawnHolder after kill_session failed: %+v", spawnErr)
	}

	r.mu.Lock()
	gotKeep := append([]string(nil), r.keepFiles...)
	gotCache := append([]string(nil), r.cacheDirs...)
	gotWS := r.workspaceGuest
	r.mu.Unlock()
	if len(gotKeep) != 1 || gotKeep[0] != ".bash_history" {
		t.Errorf("r.keepFiles wiped after spawn: got %v, want [.bash_history]", gotKeep)
	}
	if len(gotCache) != 1 || gotCache[0] != ".cache/pip" {
		t.Errorf("r.cacheDirs wiped after spawn: got %v, want [.cache/pip]", gotCache)
	}
	if gotWS != "/work/repo" {
		t.Errorf("r.workspaceGuest = %q, want /work/repo", gotWS)
	}

	sock2Raw, err := os.ReadFile(filepath.Join(recordDir, "sess2222.sock"))
	if err != nil {
		t.Fatalf("read sess2222.sock record: %v", err)
	}
	if gotSock := filepath.Base(strings.TrimSpace(string(sock2Raw))); gotSock != "holder-sess2222.sock" {
		t.Errorf("sess2222 socket = %q, want holder-sess2222.sock", gotSock)
	}

	cfg2Raw, err := os.ReadFile(filepath.Join(recordDir, "sess2222.cfg"))
	if err != nil {
		t.Fatalf("read sess2222.cfg record: %v", err)
	}
	var cfg2 struct {
		Manifest struct {
			Env []string `json:"env"`
		} `json:"manifest"`
	}
	if err := json.Unmarshal(cfg2Raw, &cfg2); err != nil {
		t.Fatalf("unmarshal sess2222.cfg: %v", err)
	}
	if got := envLookup(cfg2.Manifest.Env, "BASE_MARKER"); got != "kept" {
		t.Errorf("sess2222 BASE_MARKER = %q, want kept (baseEnv was wiped)", got)
	}
}

func TestStartHolderForwardsEventsAndKeepsSSHAgentAliveAfterReturn(t *testing.T) {
	t.Setenv("HOME", os.Getenv("HOME"))
	// Short directory path so ssh-agent.sock stays within Unix socket length limits.
	tmp := testhome.TempDir(t, "gs")
	runDir := filepath.Join(tmp, "r")
	home := filepath.Join(tmp, "h")
	for _, d := range []string{runDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Stub emits started immediately, waits briefly so startHolder has returned
	// and finishStart() has cancelled startCtx, then emits an exited event.
	stub := writeStubGuestHolder(t, tmp, "stub-holder", `#!/bin/sh
printf '{"type":"started","holder_pid":%d,"agent_pid":%d,"cols":80,"rows":24}\n' "$$" "$$" >&3
sleep 0.1
printf '{"type":"exited","session":"sess3333","code":0}\n' >&3
`)
	t.Setenv(brand.Env("GUEST_HELPER"), stub)

	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ctlR.Close()
	defer ctlW.Close()

	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()

	r := &runner{
		runDir:         runDir,
		ctlW:           proto.NewWriter(ctlW),
		holders:        map[string]*managedHolder{},
		managed:        map[int]struct{}{},
		execs:          map[string]*pendingExec{},
		freezer:        newFSFreezer(RunOptions{}),
		shutdownDone:   make(chan struct{}),
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}
	defer func() {
		r.closeSSHAgent()
		r.shutdown(time.Second)
	}()

	replied := make(chan struct{})
	_, perr := r.startHolder(runCtx, StartReq{
		Session:  "sess3333",
		Agent:    "shell",
		Argv:     []string{"/bin/sh"},
		Cwd:      tmp,
		SSHAgent: true,
		Env:      []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
	}, replied)
	close(replied)
	if perr != nil {
		t.Fatalf("startHolder failed: %+v", perr)
	}

	// SSHAgentBridge must remain alive after startHolder returns.
	agentConn, err := net.DialTimeout("unix", SSHAgentSocketPath(runDir), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh-agent socket closed after startHolder returned: %v", err)
	}
	_ = agentConn.Close()

	// Post-start holder events must still be forwarded to ctlW after startHolder returns.
	evCh := make(chan Event, 1)
	go func() {
		rd := bufio.NewReader(ctlR)
		for {
			f, rerr := proto.Read(rd)
			if rerr != nil {
				return
			}
			var ev Event
			if json.Unmarshal(f.Payload, &ev) == nil && ev.Type == "exited" {
				evCh <- ev
				return
			}
		}
	}()
	select {
	case ev := <-evCh:
		if ev.Session != "sess3333" {
			t.Fatalf("exited event session = %q, want sess3333", ev.Session)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-start exited event after startHolder returned")
	}
}

func TestShutdownStopsActiveExecAndRejectsNewExecBeforeSaveKeep(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	home := filepath.Join(tmp, "home")
	for _, d := range []string{runDir, keepDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	histPath := filepath.Join(home, ".bash_history")
	if err := os.WriteFile(histPath, []byte("before-shutdown\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir:         runDir,
		guestHome:      home,
		keepFiles:      []string{".bash_history"},
		baseEnv:        []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
		baseCwd:        tmp,
		holders:        map[string]*managedHolder{},
		managed:        map[int]struct{}{},
		execs:          map[string]*pendingExec{},
		freezer:        newFSFreezer(RunOptions{}),
		shutdownDone:   make(chan struct{}),
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}

	pidFile := filepath.Join(tmp, "exec.pid")
	if perr := r.registerExec(ExecReq{
		ID: "exec-shutdown-1",
		// Trap TERM, flush a marker into .bash_history before exiting so the
		// saved keep file proves active execs exited BEFORE saveKeepFiles ran.
		Argv: []string{"/bin/sh", "-c", "trap 'echo flushed-on-term > " + histPath + "; exit 0' TERM; echo $$ > " + pidFile + "; while true; do sleep 0.05; done"},
		Cwd:  tmp,
	}); perr != nil {
		t.Fatalf("registerExec: %+v", perr)
	}

	supConn, guestConn := net.Pipe()
	sup := link.New(supConn, link.Supervisor, link.Options{})
	gst := link.New(guestConn, link.Guest, link.Options{})
	defer func() {
		_ = sup.Close()
		_ = gst.Close()
	}()

	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		st, err := gst.Accept(t.Context())
		if err == nil {
			r.serveExec(t.Context(), st)
		}
	}()

	st, err := sup.Open(t.Context(), link.KindExec, ExecHeader{ID: "exec-shutdown-1"})
	if err != nil {
		t.Fatalf("open exec stream: %v", err)
	}
	defer st.Close()

	pid := waitForPIDFile(t, pidFile, 3*time.Second)

	// Trigger shutdown while exec is active; shutdown must cancel and join
	// active execs before persisting keep files.
	r.shutdown(time.Second)

	select {
	case <-execDone:
	case <-time.After(3 * time.Second):
		t.Fatal("serveExec did not exit on shutdown")
	}

	// Process must be gone after r.shutdown returned.
	if err := syscall.Kill(pid, 0); err == nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("active exec pid %d survived r.shutdown", pid)
	}

	// New exec registration must be rejected once stopping.
	if perr := r.registerExec(ExecReq{
		ID:   "exec-after-stop",
		Argv: []string{"/bin/true"},
	}); perr == nil {
		t.Fatal("expected registerExec to fail after shutdown began")
	}

	// Keep file must have been saved after active execs finished flushing and exiting.
	saved, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
	if err != nil || string(saved) != "flushed-on-term\n" {
		t.Fatalf("saved keep file = %q (%v), want flushed-on-term\\n", string(saved), err)
	}
}

func TestShutdownCancelsStartCtxBeforeHolderLaunch(t *testing.T) {
	t.Setenv("HOME", os.Getenv("HOME"))
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	home := filepath.Join(tmp, "home")
	for _, d := range []string{runDir, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	origVerify := verifyRunHookFn
	t.Cleanup(func() { verifyRunHookFn = origVerify })
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	verifyRunHookFn = func(ctx context.Context, _ StartReq) (string, string, string) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return "", "", ""
	}

	r := &runner{
		runDir:         runDir,
		holders:        map[string]*managedHolder{},
		managed:        map[int]struct{}{},
		execs:          map[string]*pendingExec{},
		freezer:        newFSFreezer(RunOptions{}),
		shutdownDone:   make(chan struct{}),
		nextConnNotify: make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
	}

	startErrCh := make(chan *proto.Error, 1)
	go func() {
		replied := make(chan struct{})
		defer close(replied)
		_, perr := r.startHolder(context.Background(), StartReq{
			Session: "cancelhook1",
			Agent:   "shell",
			Argv:    []string{"/bin/sh"},
			Cwd:     tmp,
			Env:     []string{"HOME=" + home, "PATH=/usr/bin:/bin"},
		}, replied)
		startErrCh <- perr
	}()

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("startHolder did not reach verifyGuestRunHook")
	}

	// Trigger shutdown while startHolder is blocked in hook verification;
	// startCtx (not runCtx) must be cancelled immediately so startWG unwinds.
	r.shutdown(300 * time.Millisecond)

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not cancel startCtx passed to verifyGuestRunHook")
	}
	if perr := <-startErrCh; perr == nil {
		t.Fatal("expected startHolder to fail after shutdown cancelled startCtx")
	}
}

func TestShutdownJoinsHolderMidKillBeforeSavingKeepFiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	keepDir := filepath.Join(tmp, "keep")
	for _, d := range []string{home, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keepPath := filepath.Join(home, ".bash_history")
	if err := os.WriteFile(keepPath, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Holder traps SIGTERM, signals readiness, then on SIGTERM waits briefly to
	// simulate flushing kept state, updates .bash_history, and exits.
	readyFile := filepath.Join(tmp, "ready")
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c",
		`trap 'sleep 0.05; echo flushed > "$2"; exit 0' TERM; echo ok > "$1"; while :; do sleep 0.05; done`,
		"_", readyFile, keepPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	mh := &managedHolder{
		id:   "killrace1",
		cmd:  cmd,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(mh.done)
	}()
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		select {
		case <-mh.done:
			t.Fatal("holder exited before installing SIGTERM trap")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	r := &runner{
		runDir:       tmp,
		opts:         RunOptions{SaveRootDir: keepDir},
		guestHome:    home,
		keepFiles:    []string{".bash_history"},
		holders:      map[string]*managedHolder{"killrace1": mh},
		managed:      map[int]struct{}{},
		execs:        map[string]*pendingExec{},
		freezer:      newFSFreezer(RunOptions{}),
		shutdownDone: make(chan struct{}),
		stopCh:       make(chan struct{}),
	}

	killDone := make(chan struct{})
	go func() {
		defer close(killDone)
		r.killHolder(KillSessionReq{Session: "killrace1", GraceMS: 5000})
	}()

	// Wait until killHolder has moved the holder out of r.holders into r.stoppingHolders.
	for {
		r.mu.Lock()
		inHolders := r.holders["killrace1"] != nil
		inStopping := len(r.stoppingHolders) > 0
		r.mu.Unlock()
		if !inHolders && inStopping {
			break
		}
		select {
		case <-mh.done:
			t.Fatal("holder exited before shutdown could race killHolder")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	// Concurrent shutdown must wait for mh.done before running saveKeepFiles.
	r.shutdown(2 * time.Second)
	<-killDone

	saved, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
	if err != nil || string(saved) != "flushed\n" {
		t.Fatalf("saved keep file = %q (%v), want flushed\\n (shutdown raced killHolder)", string(saved), err)
	}
}
