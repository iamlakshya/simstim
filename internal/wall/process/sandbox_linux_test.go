//go:build linux

package process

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
)

type fakeCgroup struct {
	freezeErr error
	thawErr   error
	thawed    bool
}

func (f *fakeCgroup) Freeze(context.Context) error { return f.freezeErr }
func (f *fakeCgroup) Thaw() error {
	f.thawed = true
	return f.thawErr
}
func (f *fakeCgroup) Remove() error { return nil }

func TestSandboxPostExitKillAndFreezeDoNotSignalRecycledPID(t *testing.T) {
	// Spawn an unrelated background process group simulating a host process
	// that reused the sandbox child's PID after cmd.Wait() reaped it.
	victim := exec.Command("sleep", "30")
	victim.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := victim.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-victim.Process.Pid, syscall.SIGKILL)
		_ = victim.Wait()
	})

	sb := NewSandbox(Spec{SessionID: "reaped01"})
	sb.started = true
	sb.cmd = &exec.Cmd{Process: &os.Process{Pid: victim.Process.Pid}}
	sb.proc.SetPID(victim.Process.Pid)
	close(sb.done)

	if err := sb.Kill(); err != nil {
		t.Fatalf("post-exit Kill: %v", err)
	}
	if err := sb.Freeze(context.Background()); err == nil {
		t.Fatalf("post-exit Freeze = nil, want error")
	}
	if err := sb.Thaw(); err != nil {
		t.Fatalf("post-exit Thaw: %v", err)
	}

	// The unrelated process must still be alive and not stopped.
	if err := syscall.Kill(victim.Process.Pid, 0); err != nil {
		t.Fatalf("unrelated process %d was killed by post-exit Sandbox.Kill: %v", victim.Process.Pid, err)
	}
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(victim.Process.Pid), "stat"))
	if err != nil {
		t.Fatalf("read victim /proc stat: %v", err)
	}
	if i := strings.LastIndex(string(stat), ")"); i >= 0 && i+2 < len(stat) && stat[i+2] == 'T' {
		t.Fatalf("unrelated process %d was stopped (SIGSTOP) by post-exit Sandbox.Freeze", victim.Process.Pid)
	}
}

func TestSandboxFreezeThawsCgroupOnError(t *testing.T) {
	thawErr := errors.New("thaw write failed")
	cg := &fakeCgroup{
		freezeErr: context.DeadlineExceeded,
		thawErr:   thawErr,
	}
	sb := NewSandbox(Spec{SessionID: "cgfreeze"})
	sb.started = true
	sb.cgroup = cg

	err := sb.Freeze(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Freeze err = %v, want DeadlineExceeded", err)
	}
	if !cg.thawed {
		t.Fatal("Freeze did not call Thaw rollback after Freeze error")
	}
	if !errors.Is(err, thawErr) {
		t.Fatalf("Freeze err = %v, want joined thaw error %v", err, thawErr)
	}
}
