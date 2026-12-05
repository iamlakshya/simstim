//go:build linux

package guest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/iamlakshya/simstim/internal/host"
)

const defaultAgentPidsMax = 4096

// computeAgentMemoryCap computes (memory.max, memory.high) for the guest's
// /sys/fs/cgroup/agent cgroup so a memory-hungry agent is OOM-killed inside
// its own cgroup before the guest kernel touches PID 1 or the holder
// (isolation spec 20.1).
func computeAgentMemoryCap(memTotal int64) (memMax, memHigh int64) {
	const (
		minTotalForCap = 128 << 20
		minReserve     = 64 << 20
		maxReserve     = 256 << 20
	)
	if memTotal <= minTotalForCap {
		return 0, 0
	}
	reserve := min(max(memTotal/8, minReserve), maxReserve)
	memMax = memTotal - reserve
	if memMax < minReserve {
		return 0, 0
	}
	memHigh = memMax - memMax/16
	return memMax, memHigh
}

// configureGuestCgroups sets up cgroup v2 accounting inside a microvm: moves
// PID 1 (and therefore holders spawned by it) into <root>/init, enables
// +memory (and +pids when the guest kernel exposes the pids controller) in
// <root>/cgroup.subtree_control, creates <root>/agent (root-owned 0755 so
// uid 1000 can inspect memory.events but cannot raise its own limits), and
// caps memory.max / memory.high (and pids.max) for agent and exec processes.
func configureGuestCgroups(cgroupRoot, meminfoPath string, selfPID int) (string, error) {
	if cgroupRoot == "" {
		cgroupRoot = defaultGuestCgroupRoot
	}
	initDir := filepath.Join(cgroupRoot, "init")
	//nolint:gosec // G301: cgroup dirs are 0755 root:root so uid 1000 cannot modify limits
	if err := os.MkdirAll(initDir, 0o755); err != nil {
		return "", fmt.Errorf("create init cgroup %s: %w", initDir, err)
	}
	if selfPID > 0 {
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(initDir, "cgroup.procs"), []byte(strconv.Itoa(selfPID)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("move init pid %d into %s: %w", selfPID, initDir, err)
		}
	}
	//nolint:gosec // G306: cgroup control files use 0644
	if err := os.WriteFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"), []byte("+memory\n"), 0o644); err != nil {
		return "", fmt.Errorf("enable memory controller in %s: %w", cgroupRoot, err)
	}
	hasPids := cgroupHasController(cgroupRoot, "pids")
	if hasPids {
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"), []byte("+pids\n"), 0o644); err != nil {
			return "", fmt.Errorf("enable pids controller in %s: %w", cgroupRoot, err)
		}
	}
	agentDir := filepath.Join(cgroupRoot, "agent")
	//nolint:gosec // G301: cgroup dirs are 0755 root:root so uid 1000 cannot modify limits
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		return "", fmt.Errorf("create agent cgroup %s: %w", agentDir, err)
	}
	sample, ok := readGuestMem(meminfoPath, agentDir)
	if !ok || sample.Total <= 0 {
		src := meminfoPath
		if src == "" {
			src = "/proc/meminfo"
		}
		return "", fmt.Errorf("read guest memory total from %s: memory info unavailable", src)
	}
	if memMax, memHigh := computeAgentMemoryCap(sample.Total); memMax > 0 {
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(agentDir, "memory.max"), []byte(strconv.FormatInt(memMax, 10)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("set agent memory.max in %s: %w", agentDir, err)
		}
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(agentDir, "memory.high"), []byte(strconv.FormatInt(memHigh, 10)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("set agent memory.high in %s: %w", agentDir, err)
		}
	}
	if hasPids {
		//nolint:gosec // G306: cgroup control files use 0644
		if err := os.WriteFile(filepath.Join(agentDir, "pids.max"), []byte(strconv.Itoa(defaultAgentPidsMax)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("set agent pids.max in %s: %w", agentDir, err)
		}
	}
	return agentDir, nil
}

func cgroupHasController(cgroupRoot, name string) bool {
	raw, err := os.ReadFile(filepath.Join(cgroupRoot, "cgroup.controllers"))
	if err != nil {
		return false
	}
	return slices.Contains(strings.Fields(string(raw)), name)
}

// openAgentCgroupFD opens dir for atomic CLONE_INTO_CGROUP placement when dir
// resides on a real cgroup v2 filesystem, returning (-1, noop) otherwise.
func openAgentCgroupFD(dir string) (int, func()) {
	return host.OpenCgroupV2FD(dir)
}

func setCmdCgroupFD(cmd *exec.Cmd, fd int) {
	if fd < 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fd
}

func hasCmdCgroupFD(cmd *exec.Cmd) bool {
	return cmd != nil && cmd.SysProcAttr != nil && cmd.SysProcAttr.UseCgroupFD
}
