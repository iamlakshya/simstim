package guest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

const (
	defaultGuestCgroupRoot = "/sys/fs/cgroup"
	defaultAgentCgroupDir  = "/sys/fs/cgroup/agent"
	agentOOMScoreAdj       = "500"
)

// placePIDInAgentCgroup moves pid into the guest agent cgroup and raises its
// oom_score_adj so OOM kills hit agent/exec processes before PID 1 or holders.
func placePIDInAgentCgroup(cgroupDir string, pid int) error {
	if pid <= 1 {
		return nil
	}
	if cgroupDir != "" {
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(cgroupDir, "cgroup.procs"), []byte(strconv.Itoa(pid)+"\n"), 0o644); err != nil {
			return fmt.Errorf("place pid %d in agent cgroup %s: %w", pid, cgroupDir, err)
		}
	}
	setAgentOOMScoreAdj(pid)
	return nil
}

func setAgentOOMScoreAdj(pid int) {
	if pid <= 1 {
		return
	}
	//nolint:gosec // G306: procfs oom_score_adj is a kernel control file
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte(agentOOMScoreAdj), 0o644)
}
