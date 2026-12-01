package chv

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestDriverOpenAndLifecycleStopDestroy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake ch-remote requires unix")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Stage a default runtime dir with a fake ch-remote script that answers
	// "info" while the API socket exists and deletes the socket on "power-button".
	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	toolsPath := filepath.Join(rp.Dir, "tools.erofs")
	if err := os.WriteFile(toolsPath, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	toolsJSON, _ := json.Marshal(microvm.ToolsRecord{
		Path:       toolsPath,
		RootHash:   strings.Repeat("a", 64),
		DataBlocks: 100,
	})
	if err := os.WriteFile(toolsPath+".json", toolsJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	fakeRemote := `#!/bin/sh
sock=""
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) sock="$2"; shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  info)
    if [ -e "$sock" ]; then
      echo '{"state":"Running"}'
      exit 0
    fi
    exit 1
    ;;
  power-button|shutdown)
    rm -f "$sock"
    exit 0
    ;;
esac
exit 1
`
	if err := os.WriteFile(rp.CHRemote, []byte(fakeRemote), 0o755); err != nil {
		t.Fatal(err)
	}

	id := "life1234"
	if _, err := (Driver{}).Open(context.Background(), id); err == nil {
		t.Fatal("Open succeeded when VMM socket did not exist")
	}

	apiSock := paths.VMMSocket(id)
	vsockSock := paths.VsockSocket(id)
	diskPath := paths.SessionDisk(id)
	for _, p := range []string{apiSock, vsockSock, diskPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sb, err := (Driver{}).Open(context.Background(), id)
	if err != nil {
		t.Fatalf("Driver.Open: %v", err)
	}
	if _, err := sb.Start(context.Background()); err == nil {
		t.Fatal("Start on already-running OpenedSandbox unexpectedly succeeded")
	}
	if err := sb.Stop(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("OpenedSandbox.Stop: %v", err)
	}
	_ = sb.Wait()
	if err := sb.Destroy(); err != nil {
		t.Fatalf("OpenedSandbox.Destroy: %v", err)
	}
	for _, p := range []string{apiSock, vsockSock} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("socket %s still exists after Destroy: %v", p, err)
		}
	}
	if _, err := os.Stat(diskPath); err != nil {
		t.Errorf("session disk %s was removed by Destroy; stop/destroy must preserve it: %v", diskPath, err)
	}
}

func TestDriverOpenAcceptsSessionDirAndKillUsesShutdownVMM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake ch-remote requires unix")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(tmp, "remote.log")
	failFlag := filepath.Join(tmp, "fail-kill")
	fakeRemote := `#!/bin/sh
echo "$*" >> ` + logPath + `
sock=""
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) sock="$2"; shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  info)
    if [ -e "$sock" ]; then
      echo '{"state":"Running"}'
      exit 0
    fi
    exit 1
    ;;
  shutdown-vmm)
    if [ -e ` + failFlag + ` ]; then
      echo "shutdown-vmm failed" >&2
      exit 1
    fi
    rm -f "$sock"
    exit 0
    ;;
esac
exit 1
`
	if err := os.WriteFile(rp.CHRemote, []byte(fakeRemote), 0o755); err != nil {
		t.Fatal(err)
	}

	id := "openpath1"
	apiSock := paths.VMMSocket(id)
	if err := os.MkdirAll(filepath.Dir(apiSock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apiSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Passing full paths.SessionDir(id) must work per wall.Driver.Open contract.
	sb, err := (Driver{}).Open(context.Background(), paths.SessionDir(id))
	if err != nil {
		t.Fatalf("Driver.Open(sessionDir): %v", err)
	}

	// When shutdown-vmm fails, Kill must return an error rather than swallowing it.
	if err := os.WriteFile(failFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sb.Kill(); err == nil {
		t.Fatal("OpenedSandbox.Kill succeeded even though ch-remote shutdown-vmm failed")
	}

	// Clearing failFlag lets shutdown-vmm succeed and remove the socket.
	_ = os.Remove(failFlag)
	if err := sb.Kill(); err != nil {
		t.Fatalf("OpenedSandbox.Kill: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if !strings.Contains(string(calls), " shutdown-vmm") {
		t.Fatalf("expected OpenedSandbox.Kill to invoke shutdown-vmm, log:\n%s", calls)
	}
}

func TestOpenedSandboxStopAndKillErrorOnCancelOrSurvivingVMM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake ch-remote requires unix")
	}
	tmp := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	if err := os.MkdirAll(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Fake ch-remote where shutdown-vmm and power-button exit 0 without stopping
	// the VMM, so info continues answering Running.
	slowFlag := filepath.Join(tmp, "slow-info")
	fakeRemote := `#!/bin/sh
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  info)
    if [ -e ` + slowFlag + ` ]; then
      sleep 1
    fi
    echo '{"state":"Running"}'
    exit 0
    ;;
  shutdown-vmm|power-button)
    exit 0
    ;;
esac
exit 1
`
	if err := os.WriteFile(rp.CHRemote, []byte(fakeRemote), 0o755); err != nil {
		t.Fatal(err)
	}

	id := "survive1"
	apiSock := paths.VMMSocket(id)
	if err := os.MkdirAll(filepath.Dir(apiSock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apiSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	sb, err := (Driver{}).Open(context.Background(), paths.SessionDir(id))
	if err != nil {
		t.Fatalf("Driver.Open: %v", err)
	}
	opened, ok := sb.(*OpenedSandbox)
	if !ok {
		t.Fatalf("Driver.Open returned %T, want *OpenedSandbox", sb)
	}

	// 1. killCtx must error (not return nil) when shutdown-vmm exits 0 but info keeps answering past deadline.
	tctx, tcancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer tcancel()
	err = opened.killCtx(tctx)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "still running after ch-remote shutdown-vmm") {
		t.Fatalf("killCtx on surviving VMM = %v, want still-running DeadlineExceeded error", err)
	}

	// 2. Stop must return context.Canceled (not nil) when ctx cancels while info is in flight.
	if err := os.WriteFile(slowFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(120 * time.Millisecond)
		ccancel()
	}()
	err = opened.Stop(cctx, 2*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stop cancelled while VMM running = %v, want context.Canceled", err)
	}
}

func TestDriverPrepareErrorsWhenRuntimeMissingAndCarriesDataBlocks(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// Missing runtime must fail Prepare instead of returning an unbootable sandbox.
	if _, err := (Driver{}).Prepare(context.Background(), wall.Spec{ID: "prep1"}); err == nil {
		t.Fatal("Driver.Prepare succeeded when microvm runtime is not installed")
	}

	// Once runtime + helper exist, Prepare builds a bootable config carrying Image.DataBlocks.
	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(tmp, "fake-helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb, err := (Driver{}).Prepare(context.Background(), wall.Spec{
		ID:     "prep2",
		Helper: helper,
		Image: &wall.ImageRef{
			Path:       filepath.Join(tmp, "rootfs.img"),
			RootHash:   strings.Repeat("a", 64),
			DataBlocks: 256,
		},
	})
	if err != nil {
		t.Fatalf("Driver.Prepare: %v", err)
	}
	chvSB, ok := sb.(*Sandbox)
	if !ok {
		t.Fatalf("expected *Sandbox, got %T", sb)
	}
	if chvSB.opts.Config.Image == nil || chvSB.opts.Config.Image.DataBlocks != 256 {
		t.Fatalf("prepared Image = %+v, want DataBlocks=256", chvSB.opts.Config.Image)
	}
	if _, err := BuildArgv(chvSB.opts.Config); err != nil {
		t.Fatalf("BuildArgv on prepared config: %v", err)
	}
}

func TestOpenedSandboxCheckRunningWaitAndPowerButtonEscalation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub required")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "live.vmm")
	if err := os.WriteFile(sock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Missing ch-remote binary must surface errors in checkRunning, Stop and Wait.
	missing := &OpenedSandbox{
		id:           "err1",
		chRemotePath: filepath.Join(dir, "no-such-ch-remote"),
		apiSocket:    sock,
	}
	if running, err := missing.checkRunning(context.Background()); !running || err == nil {
		t.Fatalf("checkRunning(missing ch-remote) = (%v, %v), want (true, err)", running, err)
	}
	if err := missing.Stop(context.Background(), 200*time.Millisecond); err == nil {
		t.Fatal("Stop(missing ch-remote) returned nil, want error")
	}
	if ex := missing.Wait(); ex.Err == nil {
		t.Fatalf("Wait(missing ch-remote) = %+v, want non-nil Err", ex)
	}

	// 2. Non-ENOENT stat error (ENOTDIR) must surface as an error, never not-running.
	badStat := &OpenedSandbox{
		id:           "err2",
		chRemotePath: "/bin/true",
		apiSocket:    filepath.Join(sock, "child"),
	}
	if running, err := badStat.checkRunning(context.Background()); !running || err == nil {
		t.Fatalf("checkRunning(ENOTDIR) = (%v, %v), want (true, err)", running, err)
	}
	if ex := badStat.Wait(); ex.Err == nil {
		t.Fatalf("Wait(ENOTDIR) = %+v, want non-nil Err", ex)
	}

	// 3. PowerButton failure escalates promptly to shutdown-vmm and removes socket.
	logPath := filepath.Join(dir, "esc.log")
	remote := filepath.Join(dir, "ch-remote")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
sock=""
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) sock="$2"; shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  power-button) echo "acpi rejected" >&2; exit 1;;
  shutdown-vmm) rm -f "$sock"; exit 0;;
  info) [ -e "$sock" ] && echo '{"state":"Running"}' && exit 0; exit 1;;
esac
exit 1
`
	if err := os.WriteFile(remote, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	escSock := filepath.Join(dir, "esc.vmm")
	if err := os.WriteFile(escSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oEsc := &OpenedSandbox{id: "esc1", chRemotePath: remote, apiSocket: escSock}
	if err := oEsc.Stop(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("Stop escalating after PowerButton failure: %v", err)
	}
	calls, _ := os.ReadFile(logPath)
	if !strings.Contains(string(calls), "shutdown-vmm") {
		t.Fatalf("expected immediate escalation to shutdown-vmm, log:\n%s", calls)
	}

	// 4. Stop with ctx deadline matching grace still escalates to shutdown-vmm.
	log2 := filepath.Join(dir, "grace.log")
	remote2 := filepath.Join(dir, "ch-remote-grace")
	script2 := `#!/bin/sh
echo "$*" >> ` + log2 + `
sock=""
cmd=""
while [ $# -gt 0 ]; do
  case "$1" in
    --api-socket) sock="$2"; shift 2;;
    *) cmd="$1"; shift;;
  esac
done
case "$cmd" in
  power-button) exit 0;;
  shutdown-vmm) rm -f "$sock"; exit 0;;
  info) [ -e "$sock" ] && echo '{"state":"Running"}' && exit 0; exit 1;;
esac
exit 1
`
	if err := os.WriteFile(remote2, []byte(script2), 0o755); err != nil {
		t.Fatal(err)
	}
	graceSock := filepath.Join(dir, "grace.vmm")
	if err := os.WriteFile(graceSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oGrace := &OpenedSandbox{id: "grace1", chRemotePath: remote2, apiSocket: graceSock}
	gctx, gcancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer gcancel()
	if err := oGrace.Stop(gctx, 150*time.Millisecond); err != nil {
		t.Fatalf("Stop with ctx deadline == grace: %v", err)
	}
	calls2, _ := os.ReadFile(log2)
	if !strings.Contains(string(calls2), "shutdown-vmm") {
		t.Fatalf("expected escalation to shutdown-vmm when grace==ctx deadline, log:\n%s", calls2)
	}
}

func TestDriverPreparePrefersHelperToolsOverLegacySidecar(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	rp := DefaultRuntimePaths()
	if err := os.MkdirAll(rp.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Plant a stale legacy tools.erofs + valid sidecar that Prepare must NOT trust over spec.Helper.
	if err := os.WriteFile(rp.Tools, []byte("stale-tools"), 0o600); err != nil {
		t.Fatal(err)
	}
	sidecar, _ := json.Marshal(microvm.ToolsRecord{
		Path:       rp.Tools,
		RootHash:   strings.Repeat("f", 64),
		DataBlocks: 16,
		FSType:     "ext4",
	})
	if err := os.WriteFile(rp.Tools+".json", sidecar, 0o600); err != nil {
		t.Fatal(err)
	}

	helper := filepath.Join(tmp, "new-helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho new-helper\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sb, err := (Driver{}).Prepare(context.Background(), wall.Spec{ID: "prep-stale", Helper: helper})
	if err != nil {
		t.Fatalf("Driver.Prepare: %v", err)
	}
	chvSB := sb.(*Sandbox)
	sha, err := microvm.FileSHA256(helper)
	if err != nil {
		t.Fatal(err)
	}
	wantTools := microvm.ToolsImagePath(paths.ToolsImagesDir(), sha)
	if chvSB.opts.Config.Tools.Path != wantTools {
		t.Fatalf("Driver.Prepare Tools.Path = %q, want helper-keyed %q (not legacy %q)", chvSB.opts.Config.Tools.Path, wantTools, rp.Tools)
	}
}
