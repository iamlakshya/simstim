//go:build linux

package gvisor

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

type fakeCgroup struct {
	freezeErr   error
	thawErr     error
	thawed      bool
	removeErrs  []error
	removeCalls int
}

func (f *fakeCgroup) Freeze(context.Context) error { return f.freezeErr }
func (f *fakeCgroup) Thaw() error {
	f.thawed = true
	return f.thawErr
}
func (f *fakeCgroup) Remove() error {
	idx := f.removeCalls
	f.removeCalls++
	if idx < len(f.removeErrs) {
		return f.removeErrs[idx]
	}
	return nil
}

func TestSandboxPostExitFreezeDoesNotSignalRecycledPID(t *testing.T) {
	victim := exec.Command("sleep", "30")
	victim.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-victim.Process.Pid, syscall.SIGKILL)
		_ = victim.Wait()
	})

	sb := NewSandbox(Spec{SessionID: "gvreap01"})
	sb.started = true
	sb.cmd = &exec.Cmd{Process: &os.Process{Pid: victim.Process.Pid}}
	sb.proc.SetPID(victim.Process.Pid)
	close(sb.exited)
	close(sb.done)

	if err := sb.Freeze(context.Background()); err == nil {
		t.Fatalf("post-exit Freeze = nil, want error")
	}
	if err := sb.Thaw(); err != nil {
		t.Fatalf("post-exit Thaw: %v", err)
	}
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(victim.Process.Pid), "stat"))
	if err != nil {
		t.Fatalf("read victim /proc stat: %v", err)
	}
	if i := strings.LastIndex(string(stat), ")"); i >= 0 && i+2 < len(stat) && stat[i+2] == 'T' {
		t.Fatalf("unrelated process %d was stopped (SIGSTOP) by post-exit gVisor Freeze", victim.Process.Pid)
	}
}

func TestSandboxFreezeDelegatesWithoutDoubleThaw(t *testing.T) {
	cg := &fakeCgroup{
		freezeErr: context.DeadlineExceeded,
		thawErr:   errors.New("should not be called"),
	}
	sb := NewSandbox(Spec{SessionID: "gvcgfreeze"})
	sb.started = true
	sb.cgroup = cg

	err := sb.Freeze(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Freeze err = %v, want DeadlineExceeded", err)
	}
	if cg.thawed {
		t.Fatal("Freeze invoked redundant Thaw on top of ChildCgroup.Freeze rollback")
	}
}

func TestSandboxDestroyReturnsCgroupErrorAndRetries(t *testing.T) {
	busy := errors.New("cgroup busy")
	cg := &fakeCgroup{removeErrs: []error{busy, nil}}
	sb := NewSandbox(Spec{SessionID: "gvcgretry"})
	sb.cgroup = cg

	if err := sb.Destroy(); !errors.Is(err, busy) {
		t.Fatalf("first Destroy err = %v, want %v", err, busy)
	}
	if cg.removeCalls != 1 {
		t.Fatalf("removeCalls after first Destroy = %d, want 1", cg.removeCalls)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("second Destroy err = %v, want nil", err)
	}
	if cg.removeCalls != 2 {
		t.Fatalf("removeCalls after second Destroy = %d, want 2", cg.removeCalls)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("third Destroy err = %v, want nil", err)
	}
	if cg.removeCalls != 2 {
		t.Fatalf("removeCalls after third Destroy = %d, want 2", cg.removeCalls)
	}
}

func TestSandboxReapPreservesRunscDeleteFailureAndRetriesInDestroy(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "work")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	deleteCountFile := filepath.Join(tmp, "delete-count")
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	// First two delete attempts fail ("container busy"); third succeeds.
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "delete" ]; then
    count=0
    if [ -f "` + deleteCountFile + `" ]; then
      count=$(cat "` + deleteCountFile + `")
    fi
    count=$((count + 1))
    echo "$count" > "` + deleteCountFile + `"
    if [ "$count" -le 2 ]; then
      echo "container busy" >&2
      exit 1
    fi
    exit 0
  fi
done
exit 0
`
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	sessDir := filepath.Join(tmp, "sess")
	sb := NewSandbox(Spec{
		SessionID:      "delfail01",
		SessionDir:     sessDir,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		RunscPath:      fakeRunsc,
	})
	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = conn.Close()

	ex := sb.Wait()
	if ex.Err == nil || !strings.Contains(ex.Err.Error(), "container busy") {
		t.Fatalf("Wait() = %+v, want delete error containing 'container busy'", ex)
	}
	// First Destroy retries delete (call 2 -> still fails) and preserves rootDir for retry.
	if err := sb.Destroy(); err == nil || !strings.Contains(err.Error(), "container busy") {
		t.Fatalf("first Destroy() = %v, want container busy error", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "runsc")); err != nil {
		t.Fatalf("runsc rootDir removed while delete still pending: %v", err)
	}
	// Second Destroy retries delete (call 3 -> succeeds) and removes rootDir.
	if err := sb.Destroy(); err != nil {
		t.Fatalf("second Destroy() = %v, want nil", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "runsc")); !os.IsNotExist(err) {
		t.Fatalf("runsc rootDir still exists after successful delete retry: %v", err)
	}
	rawCount, err := os.ReadFile(deleteCountFile)
	if err != nil || strings.TrimSpace(string(rawCount)) != "3" {
		t.Fatalf("delete count = %q (%v), want 3", strings.TrimSpace(string(rawCount)), err)
	}
}

func TestSandboxReapIgnoresAlreadyAbsentRunscContainer(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "work")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	// Upstream runsc delete --force exits 0 when the container is already
	// absent, and exits non-zero without --force.
	script := `#!/bin/sh
is_delete=0
has_force=0
for arg in "$@"; do
  if [ "$arg" = "delete" ]; then is_delete=1; fi
  if [ "$arg" = "--force" ]; then has_force=1; fi
done
if [ "$is_delete" -eq 1 ]; then
  if [ "$has_force" -eq 1 ]; then
    exit 0
  fi
  echo 'container "s-absent01" not found' >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	sb := NewSandbox(Spec{
		SessionID:      "absent01",
		SessionDir:     filepath.Join(tmp, "sess"),
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		RunscPath:      fakeRunsc,
	})
	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = conn.Close()
	if ex := sb.Wait(); ex.Code != 0 || ex.Err != nil {
		t.Fatalf("Wait() = %+v, want clean exit when container already absent", ex)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy() = %v, want nil", err)
	}
}

func TestFakeRunscSandboxLifecycle(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "work")
	state := filepath.Join(tmp, "state")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(helper), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	argsLog := filepath.Join(tmp, "runsc-args.log")
	pidFile := filepath.Join(tmp, "fake-runsc.pid")
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	script := `#!/usr/bin/env python3
import os, signal, socket, sys, time
with open(` + `"` + argsLog + `"` + `, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
if "kill" in sys.argv:
    try:
        pid = int(open(` + `"` + pidFile + `"` + `).read().strip())
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
    sys.exit(0)
if "delete" in sys.argv:
    sys.exit(0)
open(` + `"` + pidFile + `"` + `, "w").write(str(os.getpid()))
stopped = False
def on_term(*_):
    global stopped
    stopped = True
signal.signal(signal.SIGTERM, on_term)
s = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
s.sendall(b"GUEST_FD3_OK\n")
data = s.recv(64)
if data == b"PING\n":
    s.sendall(b"PONG\n")
while not stopped:
    time.sleep(0.05)
s.close()
sys.exit(0)
`
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	sessDir := filepath.Join(tmp, "sess")
	rootfs := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	sb := NewSandbox(Spec{
		SessionID:      "fake01",
		SessionDir:     sessDir,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		StateHost:      state,
		StateDirs:      []string{".claude/projects"},
		RunscPath:      fakeRunsc,
	})
	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "GUEST_FD3_OK\n" {
		t.Fatalf("read fd3 greeting = %q, %v (stderr=%q)", string(buf[:n]), err, sb.Stderr())
	}
	if _, err := conn.Write([]byte("PING\n")); err != nil {
		t.Fatalf("write PING: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read PONG: %v", err)
	}
	if string(buf[:n]) != "PONG\n" {
		t.Fatalf("reply = %q, want PONG", string(buf[:n]))
	}

	if err := sb.Stop(context.Background(), 3*time.Second); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	ex := sb.Wait()
	if ex.Code != 0 {
		t.Fatalf("Wait exit = %+v (stderr=%q)", ex, sb.Stderr())
	}
	// Calling Kill or Stop again after exit must return immediately without
	// invoking runsc kill or signaling any reaped PID.
	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill after exit: %v", err)
	}
	if err := sb.Stop(context.Background(), time.Second); err != nil {
		t.Fatalf("Stop after exit: %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	for _, gone := range []string{filepath.Join(sessDir, "runsc"), filepath.Join(sessDir, "bundle")} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Destroy left %s behind", gone)
		}
	}
	// Kept workspace and state folder survive Destroy.
	if _, err := os.Stat(ws); err != nil {
		t.Errorf("workspace disappeared after Destroy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, ".claude", "projects")); err != nil {
		t.Errorf("kept state dir disappeared after Destroy: %v", err)
	}

	logged, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "--network=none --directfs=false --ignore-cgroups --host-uds=none run --bundle") ||
		!strings.Contains(string(logged), "--pass-fd 3:3 s-fake01") ||
		!strings.Contains(string(logged), "kill s-fake01 TERM") {
		t.Errorf("unexpected runsc invocations:\n%s", string(logged))
	}
	if strings.Contains(string(logged), "kill s-fake01 KILL") {
		t.Errorf("Kill after exit should not have invoked runsc kill KILL:\n%s", string(logged))
	}
}

func TestKillWhileDeletingSkipsSignalAndWaitsForDone(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "work")
	state := filepath.Join(tmp, "state")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(helper), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}
	argsLog := filepath.Join(tmp, "args.log")
	deletingFlag := filepath.Join(tmp, "deleting")
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	script := `#!/usr/bin/env python3
import os, sys, time
with open(` + `"` + argsLog + `"` + `, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
if "delete" in sys.argv:
    open(` + `"` + deletingFlag + `"` + `, "w").write("1")
    time.sleep(0.3)
    sys.exit(0)
if "kill" in sys.argv:
    sys.exit(0)
# Exit immediately so cmd.Wait completes and reap enters runsc delete.
sys.exit(0)
`
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	rootfs := filepath.Join(tmp, "rootfs")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	sb := NewSandbox(Spec{
		SessionID:      "delrace",
		SessionDir:     filepath.Join(tmp, "sess"),
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		StateHost:      state,
		RunscPath:      fakeRunsc,
	})
	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()

	// Wait until reap has finished cmd.Wait (exited closed) and entered runsc delete.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(deletingFlag); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(deletingFlag); err != nil {
		t.Fatalf("fake runsc delete never started")
	}

	if err := sb.Kill(); err != nil {
		t.Fatalf("Kill during delete: %v", err)
	}
	logged, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "kill s-delrace KILL") {
		t.Errorf("Kill during delete should not have invoked runsc kill KILL:\n%s", string(logged))
	}
}

func TestDeleteRunscContainerBoundsHangingDescendant(t *testing.T) {
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "sleep.pid")
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	script := "#!/bin/sh\n" +
		"sleep 30 </dev/null &\n" +
		"echo $! > " + pidFile + "\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- deleteRunscContainer(ctx, fakeRunsc, filepath.Join(tmp, "root"), "s-hang01")
	}()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("deleteRunscContainer took %v, want bounded return under 1s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("deleteRunscContainer hung past 1s when descendant held stdout/stderr open")
	}
}

func TestSandboxReapPreservesNonZeroRunscDeleteNotFoundFailure(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "work")
	rootfs := filepath.Join(tmp, "rootfs")
	helper := filepath.Join(tmp, "bin", brand.HostBinary)
	for _, d := range []string{ws, rootfs, filepath.Dir(helper)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(helper, []byte("ELF"), 0o700); err != nil {
		t.Fatal(err)
	}

	deleteCountFile := filepath.Join(tmp, "delete-count")
	fakeRunsc := filepath.Join(tmp, "fake-runsc")
	// First two delete attempts fail with generic "no such file or directory"
	// output (e.g. a missing helper binary); third attempt succeeds.
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "delete" ]; then
    count=0
    if [ -f "` + deleteCountFile + `" ]; then
      count=$(cat "` + deleteCountFile + `")
    fi
    count=$((count + 1))
    echo "$count" > "` + deleteCountFile + `"
    if [ "$count" -le 2 ]; then
      echo "destroying container: exec gvisor-bin/gvisor-proc-umounter: no such file or directory" >&2
      exit 1
    fi
    exit 0
  fi
done
exit 0
`
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	sessDir := filepath.Join(tmp, "sess")
	sb := NewSandbox(Spec{
		SessionID:      "notfoundfail",
		SessionDir:     sessDir,
		HelperExe:      helper,
		Rootfs:         rootfs,
		WorkspaceHost:  ws,
		WorkspaceGuest: "/work/app",
		RunscPath:      fakeRunsc,
	})
	conn, err := sb.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = conn.Close()

	ex := sb.Wait()
	if ex.Err == nil || ex.Code == 0 || !strings.Contains(ex.Err.Error(), "no such file or directory") {
		t.Fatalf("Wait() = %+v, want non-zero delete error preserving 'no such file or directory'", ex)
	}
	if err := sb.Destroy(); err == nil || !strings.Contains(err.Error(), "no such file or directory") {
		t.Fatalf("first Destroy() = %v, want preserved delete failure", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "runsc")); err != nil {
		t.Fatalf("runsc rootDir removed while delete still pending: %v", err)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("second Destroy() = %v, want nil after retry succeeds", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "runsc")); !os.IsNotExist(err) {
		t.Fatalf("runsc rootDir still exists after successful delete retry: %v", err)
	}
}

func TestDeleteRunscContainerTryHintMatchesDeleteArgsAndRunsInShell(t *testing.T) {
	tmp := t.TempDir()
	specialDir := filepath.Join(tmp, "dir with space", "it's ok")
	if err := os.MkdirAll(specialDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeRunsc := filepath.Join(specialDir, "fake runsc")
	rootDir := filepath.Join(specialDir, "runsc root")
	argvFile := filepath.Join(tmp, "argv.txt")
	okFlag := filepath.Join(tmp, "allow-ok")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argvFile + "'\n" +
		"if [ -f '" + okFlag + "' ]; then\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$TEST_RUNSC_SILENT\" != \"1\" ]; then\n" +
		"  echo 'container busy' >&2\n" +
		"fi\n" +
		"exit 1\n"
	if err := os.WriteFile(fakeRunsc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	wantArgs := DeleteArgs(rootDir, "s-hint01")
	for _, tc := range []struct {
		name   string
		silent bool
	}{
		{name: "with stderr", silent: false},
		{name: "empty stderr", silent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(okFlag)
			_ = os.Remove(argvFile)
			if tc.silent {
				t.Setenv("TEST_RUNSC_SILENT", "1")
			} else {
				t.Setenv("TEST_RUNSC_SILENT", "")
			}

			err := deleteRunscContainer(context.Background(), fakeRunsc, rootDir, "s-hint01")
			if err == nil {
				t.Fatal("deleteRunscContainer = nil, want error")
			}
			_, hint, ok := strings.Cut(err.Error(), ". Try: ")
			if !ok || hint == "" {
				t.Fatalf("error %q missing '. Try: ' hint", err.Error())
			}
			if strings.Contains(hint, "delete --force --root") {
				t.Fatalf("Try hint has invalid flag order: %q", hint)
			}
			if !strings.Contains(hint, "--ignore-cgroups") {
				t.Fatalf("Try hint missing --ignore-cgroups: %q", hint)
			}

			if err := os.WriteFile(okFlag, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, runErr := exec.Command("/bin/sh", "-c", hint).CombinedOutput()
			if runErr != nil {
				t.Fatalf("running Try hint %q failed: %v\n%s", hint, runErr, out)
			}
			rawArgv, rerr := os.ReadFile(argvFile)
			if rerr != nil {
				t.Fatalf("read recorded argv: %v", rerr)
			}
			gotArgs := strings.Split(strings.TrimSuffix(string(rawArgv), "\n"), "\n")
			if !slices.Equal(gotArgs, wantArgs) {
				t.Fatalf("Try hint argv = %q, want %q", gotArgs, wantArgs)
			}
		})
	}
}
