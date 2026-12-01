//go:build linux

package procrun

import (
	"fmt"
	"os/exec"

	"github.com/iamlakshya/simstim/internal/wall"
)

// StartWithCgroup starts a command built by newCmd, attempting direct
// CLONE_INTO_CGROUP first and falling back to Start + cg.AddPID when the
// kernel rejects CLONE_INTO_CGROUP. The cgroup directory fd is always closed
// before returning.
func StartWithCgroup(label string, newCmd func(useCgroup bool) *exec.Cmd, cg *wall.ChildCgroup) (*exec.Cmd, *wall.ChildCgroup, error) {
	cmd := newCmd(true)
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = DefaultReapWaitDelay
	}
	err := cmd.Start()
	if err != nil && cg != nil && cmd.SysProcAttr != nil && cmd.SysProcAttr.UseCgroupFD {
		cg.CloseFD()
		cmd = newCmd(false)
		if cmd.WaitDelay == 0 {
			cmd.WaitDelay = DefaultReapWaitDelay
		}
		err = cmd.Start()
		if err == nil {
			if addErr := cg.AddPID(cmd.Process.Pid); addErr != nil {
				_ = cg.Remove()
				cg = nil
			}
		}
	}
	if cg != nil {
		cg.CloseFD()
	}
	if err != nil {
		return nil, cg, fmt.Errorf("start %s: %w", label, err)
	}
	return cmd, cg, nil
}
