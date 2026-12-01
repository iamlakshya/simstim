package nitro

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// SysfsInfo holds the pool and PCIe slot readings parsed from
// /sys/class/misc/nitro_enclaves/.
type SysfsInfo struct {
	HasMemPool       bool
	HasPCIeSlots     bool
	CPUPoolCount     int64
	MemPoolBytes     int64
	MemPoolFreeBytes int64
	PCIeSlots        int64
	PCIeSlotsUsed    int64
}

// ReadSysfs parses /sys/class/misc/nitro_enclaves (or a fake test directory).
func ReadSysfs(root string) SysfsInfo {
	var info SysfsInfo
	if root == "" {
		return info
	}
	memDir := filepath.Join(root, "mem_pool")
	if fi, err := os.Stat(memDir); err == nil && fi.IsDir() {
		info.HasMemPool = true
		info.MemPoolBytes, _ = readFirstInt64(memDir, "size", "total", "total_bytes", "bytes")
		freeBytes, foundFree := readFirstInt64(memDir, "free", "available", "free_bytes")
		if foundFree {
			info.MemPoolFreeBytes = freeBytes
		} else if info.MemPoolBytes > 0 {
			if used, foundUsed := readFirstInt64(memDir, "used", "used_bytes"); foundUsed {
				if used <= info.MemPoolBytes {
					info.MemPoolFreeBytes = info.MemPoolBytes - used
				}
			} else {
				info.MemPoolFreeBytes = info.MemPoolBytes
			}
		}
	}
	slotsPath := filepath.Join(root, "pcie_slots")
	if raw, err := os.ReadFile(filepath.Clean(slotsPath)); err == nil {
		info.HasPCIeSlots = true
		info.PCIeSlots, info.PCIeSlotsUsed = parsePCIeSlots(string(raw))
	}
	cpuDir := filepath.Join(root, "cpu_pool")
	if fi, err := os.Stat(cpuDir); err == nil && fi.IsDir() {
		info.CPUPoolCount = readCPUPoolCount(cpuDir)
	}
	return info
}

// IsSupportedHostKernel reports whether release meets the Amazon Linux 2023
// kernel6.18 floor (6.18.51-120.162.amzn2023 or later), or whether sysfs
// exposes both mem_pool/ and pcie_slots (spec 5.1 inference).
func IsSupportedHostKernel(release string, sysfs SysfsInfo) (supported, inferred bool) {
	if isAL2023NitroKernel(release) {
		return true, false
	}
	if sysfs.HasMemPool && sysfs.HasPCIeSlots {
		return true, true
	}
	return false, false
}

type al2023KernelVersion struct {
	major int
	minor int
	patch int
	rel1  int
	rel2  int
}

func parseAL2023Kernel(release string) (al2023KernelVersion, bool) {
	s := strings.TrimSpace(release)
	if s == "" || !strings.Contains(s, "amzn2023") {
		return al2023KernelVersion{}, false
	}
	maj, minVal, ok := api.ParseKernelMajorMinor(s)
	if !ok {
		return al2023KernelVersion{}, false
	}
	verPart, rest, hasDash := strings.Cut(s, "-")
	parts := strings.Split(verPart, ".")
	if len(parts) < 3 {
		return al2023KernelVersion{}, false
	}
	patch, err := strconv.Atoi(leadingDigits(parts[2]))
	if err != nil {
		return al2023KernelVersion{}, false
	}
	out := al2023KernelVersion{major: maj, minor: minVal, patch: patch}
	if hasDash {
		relParts := strings.Split(rest, ".")
		if len(relParts) >= 2 {
			r1, err1 := strconv.Atoi(leadingDigits(relParts[0]))
			r2, err2 := strconv.Atoi(leadingDigits(relParts[1]))
			if err1 == nil && err2 == nil {
				out.rel1 = r1
				out.rel2 = r2
			}
		}
	}
	return out, true
}

func compareAL2023Kernel(a, b al2023KernelVersion) int {
	for _, pair := range [][2]int{
		{a.major, b.major},
		{a.minor, b.minor},
		{a.patch, b.patch},
		{a.rel1, b.rel1},
		{a.rel2, b.rel2},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}

func isAL2023NitroKernel(release string) bool {
	floor, ok := parseAL2023Kernel(wallpins.NitroMinAL2023KernelRelease)
	if !ok {
		return false
	}
	got, ok := parseAL2023Kernel(release)
	if !ok {
		return false
	}
	return compareAL2023Kernel(got, floor) >= 0
}

func recordSysfsFacts(facts map[string]string, info SysfsInfo) {
	if info.HasPCIeSlots {
		facts["pcie_slots"] = strconv.FormatInt(info.PCIeSlots, 10)
		if info.PCIeSlotsUsed > 0 {
			facts["pcie_slots_used"] = strconv.FormatInt(info.PCIeSlotsUsed, 10)
		}
	}
	if info.HasMemPool {
		facts["mem_pool_bytes"] = strconv.FormatInt(info.MemPoolBytes, 10)
		facts["mem_pool_free_bytes"] = strconv.FormatInt(info.MemPoolFreeBytes, 10)
	}
	if info.CPUPoolCount > 0 {
		facts["cpu_pool_count"] = strconv.FormatInt(info.CPUPoolCount, 10)
	}
}

func readFirstInt64(dir string, names ...string) (int64, bool) {
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		if v, ok := parseInt64Token(string(raw)); ok {
			return v, true
		}
	}
	return 0, false
}

func parsePCIeSlots(raw string) (total, used int64) {
	trimmed := strings.TrimSpace(raw)
	if v, ok := parseInt64Token(trimmed); ok {
		return v, 0
	}
	for _, line := range strings.Split(trimmed, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			k, v, ok = strings.Cut(strings.TrimSpace(line), "=")
		}
		if !ok {
			continue
		}
		n, nok := parseInt64Token(v)
		if !nok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "total", "slots", "max", "pcie_slots":
			total = n
		case "used", "in_use":
			used = n
		}
	}
	return total, used
}

func readCPUPoolCount(cpuDir string) int64 {
	if raw, err := os.ReadFile(filepath.Join(cpuDir, "cpus")); err == nil {
		if n := countCPUSet(string(raw)); n > 0 {
			return n
		}
	}
	v, _ := readFirstInt64(cpuDir, "count", "nr_cpus")
	return v
}

func countCPUSet(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	var total int64
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.ParseInt(strings.TrimSpace(loStr), 10, 64)
			hi, err2 := strconv.ParseInt(strings.TrimSpace(hiStr), 10, 64)
			if err1 == nil && err2 == nil && hi >= lo {
				total += hi - lo + 1
			}
			continue
		}
		if _, err := strconv.ParseInt(part, 10, 64); err == nil {
			total++
		}
	}
	return total
}

func parseInt64Token(raw string) (int64, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
