package mutagen

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestCorruptStateFilesFailClosedWithoutStoppingDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + logPath + "'\nexit 0\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := testhome.TempDir(t, "mc")
	dataDir := DataDir(stateDir)
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "corr1234",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Corrupt sessions.json and verify Start, StopForSession, and Handle.Stop
	// all fail closed without overwriting the file or running `daemon stop`.
	corrupt := []byte("{not-valid-json")
	if err := os.WriteFile(SessionsPath(dataDir), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "other999",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/other",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	}); err == nil {
		t.Fatal("Start unexpectedly succeeded with corrupt sessions.json")
	}
	if err := StopForSession(context.Background(), stateDir, "box", "corr1234"); err == nil {
		t.Fatal("StopForSession unexpectedly succeeded with corrupt sessions.json")
	}
	if err := h.Stop(context.Background()); err == nil {
		t.Fatal("Handle.Stop unexpectedly succeeded with corrupt sessions.json")
	}
	if got, err := os.ReadFile(SessionsPath(dataDir)); err != nil || string(got) != string(corrupt) {
		t.Fatalf("corrupt sessions.json was overwritten: %q (%v)", string(got), err)
	}
	if logged, err := os.ReadFile(logPath); err != nil || strings.Contains(string(logged), "daemon stop") {
		t.Fatalf("daemon stop ran despite corrupt sessions.json (err=%v):\n%s", err, string(logged))
	}

	// Also verify corrupt homes.json fails SaveSessionHome and Start cleanly.
	if err := os.WriteFile(HomesPath(dataDir), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSessionHome(HomesPath(dataDir), "t.box.test", "/home/agent"); err == nil {
		t.Fatal("SaveSessionHome unexpectedly succeeded with corrupt homes.json")
	}
	if got, err := os.ReadFile(HomesPath(dataDir)); err != nil || string(got) != string(corrupt) {
		t.Fatalf("corrupt homes.json was overwritten: %q (%v)", string(got), err)
	}
}

func TestStaleHandleStopDoesNotTerminateReplacementSync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + logPath + "'\nexit 0\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := testhome.TempDir(t, "mg")
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	opts := StartOptions{
		StateDir:        stateDir,
		HostName:        "box",
		SessionID:       "gen12345",
		LaptopDir:       laptopDir,
		RemoteWorkspace: "/work/app",
		RemoteHome:      "/home/agent",
		BinOverride:     mockBin,
		SkipSSHSetup:    true,
	}

	h1, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("Start(1): %v", err)
	}
	if err := StopForSession(context.Background(), stateDir, "box", "gen12345"); err != nil {
		t.Fatalf("StopForSession: %v", err)
	}
	h2, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("Start(2): %v", err)
	}

	// Clear the log before invoking the stale handle so any spurious terminate
	// or daemon stop is immediately visible.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h1.Stop(context.Background()); err != nil {
		t.Fatalf("stale h1.Stop: %v", err)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(logged)) != "" {
		t.Fatalf("stale h1.Stop invoked mutagen on replacement sync:\n%s", string(logged))
	}
	active := ListActive(stateDir)
	if len(active) != 1 || active[0].Generation != h2.generation {
		t.Fatalf("ListActive after stale h1.Stop = %+v, want h2 generation %q preserved", active, h2.generation)
	}

	// Stopping h2 tears down the live sync cleanly.
	if err := h2.Stop(context.Background()); err != nil {
		t.Fatalf("h2.Stop: %v", err)
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after h2.Stop = %+v, want empty", active)
	}

	// Failed replacement Start (at daemon start or initial terminate) must
	// preserve the existing generation so its handle can still stop the sync.
	failDaemon := filepath.Join(tmp, "fail-daemon")
	failTerm := filepath.Join(tmp, "fail-term")
	repBin := filepath.Join(tmp, "rep-mutagen")
	repScript := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ "$1" = "daemon" ] && [ "$2" = "start" ] && [ -f '` + failDaemon + `' ]; then
  echo "daemon start failed" >&2
  exit 1
fi
if [ "$1" = "sync" ] && [ "$2" = "terminate" ] && [ -f '` + failTerm + `' ]; then
  echo "daemon busy" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(repBin, []byte(repScript), 0o700); err != nil {
		t.Fatal(err)
	}
	opts.BinOverride = repBin
	h3, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("Start(3): %v", err)
	}
	if err := os.WriteFile(failDaemon, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), opts); err == nil {
		t.Fatal("replacement Start unexpectedly succeeded while daemon start failed")
	}
	if active := ListActive(stateDir); len(active) != 1 || active[0].Generation != h3.generation {
		t.Fatalf("ListActive after failed daemon-start replacement = %+v, want preserved h3 generation %q", active, h3.generation)
	}
	_ = os.Remove(failDaemon)

	if err := os.WriteFile(failTerm, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), opts); err == nil {
		t.Fatal("replacement Start unexpectedly succeeded while initial terminate failed")
	}
	if active := ListActive(stateDir); len(active) != 1 || active[0].Generation != h3.generation {
		t.Fatalf("ListActive after failed terminate replacement = %+v, want preserved h3 generation %q", active, h3.generation)
	}
	_ = os.Remove(failTerm)

	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h3.Stop(context.Background()); err != nil {
		t.Fatalf("h3.Stop after failed replacements: %v", err)
	}
	loggedAfter, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(loggedAfter), "sync terminate "+h3.Name()) {
		t.Fatalf("h3.Stop did not terminate preserved sync:\n%s", string(loggedAfter))
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after h3.Stop = %+v, want empty", active)
	}
}

func TestRunMutagenAndSSHProbesBoundCapturedOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	tmp := t.TempDir()

	// 1. runMutagen caps combined stdout/stderr to MaxStderrBytes while retaining tail.
	noisyBin := filepath.Join(tmp, "noisy-mutagen")
	script := "#!/bin/sh\nawk 'BEGIN { for (i=0; i<4000; i++) printf \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\n\" }'\necho 'TAIL-MARKER' >&2\nexit 1\n"
	if err := os.WriteFile(noisyBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	err := runMutagen(context.Background(), 10*time.Second, noisyBin, os.Environ(), "sync", "create")
	if err == nil {
		t.Fatal("expected error from noisy-mutagen")
	}
	if len(err.Error()) > provider.MaxStderrBytes+256 {
		t.Fatalf("runMutagen error length = %d, exceeded MaxStderrBytes (%d)", len(err.Error()), provider.MaxStderrBytes)
	}
	if !strings.Contains(err.Error(), "TAIL-MARKER") {
		t.Fatalf("runMutagen error lost tail marker: %q", err.Error()[max(0, len(err.Error())-80):])
	}

	// 2. probeRemoteSessionPathsOnce and probeRemoteHome cap stdout and cancel noisy ssh peers.
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(binDir, "ssh")
	sshScript := "#!/bin/sh\ntrap '' PIPE\nawk 'BEGIN { for (i=0; i<2000; i++) printf \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n\" }'\nsleep 10\n"
	if err := os.WriteFile(fakeSSH, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	if _, _, err := probeRemoteSessionPathsOnce(context.Background(), "", "demo"); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("probeRemoteSessionPathsOnce err = %v, want output limit error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("probeRemoteSessionPathsOnce hung %v on noisy ssh output", elapsed)
	}

	start = time.Now()
	if home := probeRemoteHome(context.Background(), "", "demo"); home != "" {
		t.Fatalf("probeRemoteHome on oversized output = %q, want empty", home)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("probeRemoteHome hung %v on noisy ssh output", elapsed)
	}

	// Verify prepareSyncSSH delegates OpenSSH check to client.CheckLocalOpenSSH.
	oldSSH := "#!/bin/sh\necho 'OpenSSH_8.9p1 Ubuntu-3' >&2\nexit 0\n"
	if err := os.WriteFile(fakeSSH, []byte(oldSSH), 0o700); err != nil {
		t.Fatal(err)
	}
	_, _, err = prepareSyncSSH(context.Background(), StartOptions{StateDir: tmp, HomeDir: tmp}, tmp, filepath.Join(tmp, "homes.json"))
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "ssh_old" {
		t.Fatalf("prepareSyncSSH with old ssh err = %#v, want ssh_old UserError", err)
	}
}

func TestFailedRegisterStartStateChecksStateLockBeforeStoppingDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "mutagen.log")
	enteredFIFO := filepath.Join(tmp, "entered.fifo")
	releaseFIFO := filepath.Join(tmp, "release.fifo")
	for _, p := range []string{enteredFIFO, releaseFIFO} {
		if out, err := exec.CommandContext(context.Background(), "mkfifo", p).CombinedOutput(); err != nil {
			t.Fatalf("mkfifo %s: %v (%s)", p, err, out)
		}
	}

	stateDir := testhome.TempDir(t, "mtoctou")
	dataDir := DataDir(stateDir)
	laptopDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(laptopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nameA := SessionName("box", "aaaa1111")
	nameC := SessionName("box", "cccc3333")
	pauseFlag := filepath.Join(tmp, "pause-terminate")
	failRestartFlag := filepath.Join(tmp, "fail-restart")
	mockBin := filepath.Join(tmp, "mock-mutagen")
	script := `#!/bin/sh
printf '%s\n' "$*" >> '` + logPath + `'
if [ -f '` + pauseFlag + `' ] && [ "$1" = "sync" ] && [ "$2" = "terminate" ] && { [ "$3" = "` + nameA + `" ] || [ "$3" = "` + nameC + `" ]; }; then
  rm -f '` + pauseFlag + `'
  printf 'entered\n' > '` + enteredFIFO + `'
  IFS= read -r _ < '` + releaseFIFO + `'
fi
if [ -f '` + failRestartFlag + `' ]; then
  case "$1 $2" in
    "daemon start") echo "unable to start daemon" >&2; exit 1 ;;
    "sync terminate") echo "unable to connect to daemon" >&2; exit 1 ;;
  esac
fi
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	armPause := func() {
		t.Helper()
		if err := os.WriteFile(pauseFlag, []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	waitPause := func(step string) {
		t.Helper()
		if _, err := os.ReadFile(enteredFIFO); err != nil {
			t.Fatalf("wait for %s sync terminate entry: %v", step, err)
		}
	}
	releasePause := func(step string) {
		t.Helper()
		if err := os.WriteFile(releaseFIFO, []byte("go\n"), 0o600); err != nil {
			t.Fatalf("release %s: %v", step, err)
		}
	}
	readLog := func() string {
		t.Helper()
		b, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	clearLog := func() {
		t.Helper()
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mkOpts := func(id string) StartOptions {
		return StartOptions{
			StateDir: stateDir, HostName: "box", SessionID: id,
			LaptopDir: laptopDir, RemoteWorkspace: "/work/" + id, RemoteHome: "/home/agent",
			BinOverride: mockBin, SkipSSHSetup: true,
		}
	}
	type startRes struct {
		h   *Handle
		err error
	}
	startPaused := func(step, id string) <-chan startRes {
		t.Helper()
		armPause()
		ch := make(chan startRes, 1)
		go func() {
			h, err := Start(context.Background(), mkOpts(id))
			ch <- startRes{h: h, err: err}
		}()
		waitPause(step)
		return ch
	}

	// 1. Session A passes validateStartState while sessions.json is empty and
	// pauses in initial sync terminate; Session B concurrently starts and
	// registers. Failing A's registerStartState must NOT stop the shared daemon.
	resA := startPaused("A", "aaaa1111")
	hB, err := Start(context.Background(), mkOpts("bbbb2222"))
	if err != nil {
		t.Fatalf("Start(B): %v", err)
	}
	// Force A's registerStartState to fail deterministically on loadHomes.
	homesPath := HomesPath(dataDir)
	origHomes, err := os.ReadFile(homesPath)
	if err != nil {
		t.Fatalf("read homes.json: %v", err)
	}
	if err := os.Remove(homesPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(homesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	releasePause("A")
	if out := <-resA; out.err == nil {
		t.Fatal("Start(A) unexpectedly succeeded with homes.json replaced by directory")
	}
	if logged := readLog(); strings.Contains(logged, "daemon stop") {
		t.Fatalf("failed registerStartState stopped shared daemon while B was active:\n%s", logged)
	}
	if active := ListActive(stateDir); len(active) != 1 || active[0].SessionID != "bbbb2222" {
		t.Fatalf("ListActive after failed A = %+v, want only B", active)
	}

	// Restore homes.json for subsequent cases.
	if err := os.Remove(homesPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(homesPath, origHomes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Concurrent Stop of the last prior session (B) between C's initial
	// daemon start and registerStartState stops the daemon; C must re-ensure
	// daemon start after registerStartState before sync create.
	clearLog()
	resC := startPaused("C", "cccc3333")
	if err := hB.Stop(context.Background()); err != nil {
		t.Fatalf("hB.Stop: %v", err)
	}
	releasePause("C")
	outC := <-resC
	if outC.err != nil {
		t.Fatalf("Start(C): %v", outC.err)
	}
	logged2 := readLog()
	stopIdx := strings.Index(logged2, "daemon stop")
	createIdx := strings.Index(logged2, "sync create --name "+nameC)
	if stopIdx < 0 || createIdx < 0 || stopIdx > createIdx {
		t.Fatalf("expected daemon stop before C sync create:\n%s", logged2)
	}
	if !strings.Contains(logged2[stopIdx:createIdx], "daemon start") {
		t.Fatalf("Start(C) did not re-ensure daemon start between B's daemon stop and C's sync create:\n%s", logged2)
	}
	if err := outC.h.Stop(context.Background()); err != nil {
		t.Fatalf("outC.h.Stop: %v", err)
	}

	// 3. When no other session is active and registerStartState fails,
	// stopDaemonIfNoOtherActive stops the daemon under the state lock.
	clearLog()
	resA2 := startPaused("solo A", "aaaa1111")
	_ = os.Remove(homesPath)
	if err := os.Mkdir(homesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	releasePause("solo A")
	if out := <-resA2; out.err == nil {
		t.Fatal("solo Start(A) unexpectedly succeeded with homes.json directory")
	}
	if logged3 := readLog(); !strings.Contains(logged3, "daemon stop") {
		t.Fatalf("solo failed registerStartState did not stop idle daemon:\n%s", logged3)
	}

	// 4. If the post-registration daemon start fails while the daemon is down,
	// Start unregisters its newly written record directly instead of leaking it.
	_ = os.Remove(homesPath)
	resA3 := startPaused("restart-fail A", "aaaa1111")
	if err := os.WriteFile(failRestartFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	releasePause("restart-fail A")
	if out := <-resA3; out.err == nil {
		t.Fatal("Start(A) unexpectedly succeeded when post-registration daemon start failed")
	}
	if active := ListActive(stateDir); len(active) != 0 {
		t.Fatalf("ListActive after failed post-registration daemon start = %+v, want empty", active)
	}
}
