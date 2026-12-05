package guest

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// GuestMemSample holds the guest's view of its own memory and cgroup OOM kills
// (emitted as untrusted ctl "mem" claims; spec 10.3 and 20.10).
type GuestMemSample struct {
	Used      int64
	Total     int64
	Available int64
	AgentRSS  int64
	Overhead  int64
	OOMKills  int64
}

// readGuestMem parses /proc/meminfo (meminfoPath) and optionally a cgroup v2
// directory (cgroupDir) to build a ctl "mem" event payload.
func readGuestMem(meminfoPath, cgroupDir string) (GuestMemSample, bool) {
	return readGuestMemAt(meminfoPath, cgroupDir, "/proc")
}

func readGuestMemAt(meminfoPath, cgroupDir, procRoot string) (GuestMemSample, bool) {
	if meminfoPath == "" {
		meminfoPath = filepath.Join(procRoot, "meminfo")
	}
	raw, err := os.ReadFile(meminfoPath)
	if err != nil {
		return GuestMemSample{}, false
	}
	var totalKB, availKB, freeKB int64
	var hasTotal, hasAvail bool
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, hasTotal = val, true
		case "MemAvailable:":
			availKB, hasAvail = val, true
		case "MemFree:":
			freeKB = val
		}
	}
	if !hasTotal || totalKB <= 0 {
		return GuestMemSample{}, false
	}
	if !hasAvail {
		availKB = freeKB
	}
	total := totalKB * 1024
	avail := min(availKB*1024, total)
	used := max(total-avail, 0)

	cgDir := cgroupDir
	if cgDir == "" {
		cgDir = defaultAgentCgroupDir
		if _, err := os.Stat(filepath.Join(cgDir, "memory.events")); err != nil {
			cgDir = defaultGuestCgroupRoot
		}
	}
	var oomKills int64
	if evRaw, err := os.ReadFile(filepath.Join(cgDir, "memory.events")); err == nil {
		for _, line := range strings.Split(string(evRaw), "\n") {
			if rest, ok := strings.CutPrefix(line, "oom_kill "); ok {
				if n, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil && n > 0 {
					oomKills = n
				}
			}
		}
	}
	agentRSS := readCgroupRSS(cgDir, procRoot)
	overhead := max(used-agentRSS, 0)
	return GuestMemSample{
		Used:      used,
		Total:     total,
		Available: avail,
		AgentRSS:  agentRSS,
		Overhead:  overhead,
		OOMKills:  oomKills,
	}, true
}

// readCgroupRSS sums VmRSS (in bytes) for every process listed in
// <cgroupDir>/cgroup.procs (spec 20.10: inside-guest overhead is MemTotal
// less MemAvailable less the RSS of the agent's process group).
func readCgroupRSS(cgroupDir, procRoot string) int64 {
	if cgroupDir == "" || procRoot == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(cgroupDir, "cgroup.procs"))
	if err != nil {
		return 0
	}
	var sum int64
	for _, field := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 {
			continue
		}
		sum += readProcVmRSS(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	}
	return sum
}

func readProcVmRSS(statusPath string) int64 {
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil && kb > 0 {
					return kb * 1024
				}
			}
		}
	}
	return 0
}
