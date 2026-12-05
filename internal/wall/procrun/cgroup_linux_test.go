//go:build linux

package procrun

import (
	"os/exec"
	"syscall"
	"testing"

	"github.com/iamlakshya/simstim/internal/wall"
)

func TestStartWithCgroupReturnsNilOnCloneIntoCgroupFallback(t *testing.T) {
	var calls []bool
	cmd, gotCG, err := StartWithCgroup("test-child", func(useCgroup bool) *exec.Cmd {
		calls = append(calls, useCgroup)
		c := exec.Command("/bin/sh", "-c", "exit 0")
		if useCgroup {
			// Force CLONE_INTO_CGROUP to fail with EBADF deterministically.
			c.SysProcAttr = &syscall.SysProcAttr{
				UseCgroupFD: true,
				CgroupFD:    999999,
			}
		}
		return c
	}, &wall.ChildCgroup{})
	if err != nil {
		t.Fatalf("StartWithCgroup: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("newCmd calls = %v, want [true false]", calls)
	}
	if gotCG != nil {
		t.Fatalf("returned cgroup = %v, want nil on non-atomic CLONE_INTO_CGROUP fallback", gotCG)
	}
	if cmd.WaitDelay <= 0 {
		t.Fatalf("cmd.WaitDelay = %v, want > 0", cmd.WaitDelay)
	}
}
