//go:build linux

package gvisor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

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
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "delete" ]; then
    echo 'container "s-absent01" not found' >&2
    exit 1
  fi
done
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
