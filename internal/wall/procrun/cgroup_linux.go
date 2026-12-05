//go:build linux

package procrun

import (
	"fmt"
	"os/exec"

	"github.com/iamlakshya/simstim/internal/wall"
)

// StartWithCgroup starts a command built by newCmd, attempting atomic
// CLONE_INTO_CGROUP placement first. When the kernel rejects CLONE_INTO_CGROUP,
// the unused child cgroup is removed and cmd is retried without a cgroup so
// callers fall back to process-tree freezing rather than trusting a cgroup
// that could miss descendants forked before post-start AddPID. The cgroup
// directory fd is always closed before returning.
func StartWithCgroup(label string, newCmd func(useCgroup bool) *exec.Cmd, cg *wall.ChildCgroup) (*exec.Cmd, *wall.ChildCgroup, error) {
	cmd := newCmd(true)
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = DefaultReapWaitDelay
	}
	err := cmd.Start()
	if err != nil && cg != nil && cmd.SysProcAttr != nil && cmd.SysProcAttr.UseCgroupFD {
		cg.CloseFD()
		_ = cg.Remove()
		cg = nil
		cmd = newCmd(false)
		if cmd.WaitDelay == 0 {
			cmd.WaitDelay = DefaultReapWaitDelay
		}
		err = cmd.Start()
	}
	if cg != nil {
		cg.CloseFD()
	}
	if err != nil {
		return nil, cg, fmt.Errorf("start %s: %w", label, err)
	}
	return cmd, cg, nil
}
