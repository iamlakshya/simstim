package host

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

// powerSupplyRoot is overridden in tests to test on-battery detection.
var powerSupplyRoot = "/sys/class/power_supply"

// Facts answers host.facts: a fast, read-only snapshot of this host's wall
// level, free room, pressure, cached images and health (isolation spec 14.10.2).
func Facts() api.HostFacts {
	now := time.Now().UTC()
	boot := BootID()
	memForSessions := admitMemoryLimit()
	// Facts reads without place.lock for a fast, read-only snapshot while
	// using the same reservation and sandbox-count rules as admission.
	reserved, sandboxes, scanErr := scanReservedSandboxFootprint(boot, "", now)
	return buildFactsSnapshot(boot, memForSessions, reserved, sandboxes, now, scanErr)
}

func buildFactsSnapshot(boot string, memForSessions, reserved int64, sandboxes int, now time.Time, scanErr error) api.HostFacts {
	memTotal := MemTotal()
	memAvail := meminfoBytes("MemAvailable:")

	room := memForSessions - reserved
	if memForSessions <= 0 {
		room = memAvail
	}
	if room < 0 {
		room = 0
	}

	diskDir := existingAncestor(paths.DataDir())
	diskFree := DiskFree(diskDir)
	memPSI := readPressure(filepath.Join(procRoot, "pressure", "memory")).some.avg10
	cpuPSI := hostCPUPressure()
	onBattery := hostOnBattery()

	level, probes := factsWallLevel()
	f := api.HostFacts{
		At:             now,
		BootID:         boot,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		Level:          level,
		CPUs:           runtime.NumCPU(),
		MemTotal:       memTotal,
		MemForSessions: memForSessions,
		MemReserved:    reserved,
		Room:           room,
		MemAvailable:   memAvail,
		PressureMem:    memPSI,
		PressureCPU:    cpuPSI,
		DiskFree:       diskFree,
		Sandboxes:      sandboxes,
		Images:         cachedImageKeys(),
		Runtimes:       listInstalledRuntimes(filepath.Join(paths.ArtefactsDir(), "runtime")),
		OnBattery:      onBattery,
	}
	f.Draining, f.Health = factsHealth(diskDir, memPSI, onBattery, probes, scanErr)
	return f
}

func factsHealth(diskDir string, memPSI float64, onBattery bool, probes []wall.Probe, scanErr error) (draining string, health []api.Health) {
	now := healthNow().UTC()
	var drain *DrainMark
	if mark, ok := readDrainMark(); ok {
		draining = mark.Reason
		drain = &mark
	}
	avail, total, _ := healthDiskUsage(diskDir)
	pins, pinErr := supply.DefaultRuntimePins()
	health = EvaluateHealth(HealthInput{
		Now:             now,
		Drain:           drain,
		RebootRequired:  exists(rebootRequiredPath),
		DiskAvail:       avail,
		DiskTotal:       total,
		LargestImage:    largestStoredImageBytes(),
		MemPSI:          memPSI,
		RecentVMCrashes: recentVMCrashes(now),
		RuntimePins:     pins,
	})
	if pinErr != nil {
		health = append(health, api.Health{
			ID:       "runtime-pins",
			Severity: api.HealthWarn,
			Text:     pinErr.Error(),
			Try:      "update the client and run host upgrade",
		})
	}
	if scanErr != nil {
		health = append(health, api.Health{
			ID:       "sessions-unreadable",
			Severity: api.HealthWarn,
			Text:     "session reservation snapshot is incomplete: " + scanErr.Error(),
			Try:      "check permissions and manifests under " + homeRelative(paths.SessionsDir()),
		})
	}
	if onBattery {
		health = append(health, api.Health{
			ID:       "on-battery",
			Severity: api.HealthWarn,
			Text:     "host is running on battery",
		})
	}
	for _, wp := range probes {
		if wp.Level == wall.MicroVM && !wp.OK && strings.Contains(wp.Reason, "not installed in the artefact store") {
			health = append(health, api.Health{
				ID:       "runtime-missing",
				Severity: api.HealthBlocksNew,
				Level:    api.LevelMicroVM,
				Text:     wp.Reason,
				Try:      wp.Fix,
			})
			break
		}
	}
	sortHealth(health)
	return draining, health
}

func factsWallLevel() (string, []wall.Probe) {
	probes, ok := wall.ReadCache(paths.WallProbes(), BootID(), version.Version)
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		probes = wall.ProbeDrivers(ctx, AllWallDrivers())
		cancel()
		_ = wall.WriteCache(paths.WallProbes(), BootID(), version.Version, probes)
	}
	p := api.CapProbe{
		OS:    runtime.GOOS,
		Arch:  runtime.GOARCH,
		Walls: wall.ToAPIProbes(probes),
	}
	now, _ := api.LevelsFor(p, api.RuntimeStatus{})
	return now, probes
}

func cachedImageKeys() []string {
	list, err := ListImages()
	if err != nil || len(list) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, rec := range list {
		add(rec.Digest)
		add(rec.PlatformDigest)
		add(rec.Ref)
	}
	sort.Strings(out)
	return out
}

func hostOnBattery() bool {
	entries, err := os.ReadDir(powerSupplyRoot)
	if err != nil {
		return false
	}
	hasBattery, acOnline, discharging := false, false, false
	for _, e := range entries {
		dir := filepath.Join(powerSupplyRoot, e.Name())
		typBytes, err := os.ReadFile(filepath.Join(dir, "type"))
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(typBytes)) {
		case "Mains", "USB", "USB_PD", "USB_C":
			if online, err := os.ReadFile(filepath.Join(dir, "online")); err == nil && strings.TrimSpace(string(online)) == "1" {
				acOnline = true
			}
		case "Battery":
			hasBattery = true
			if st, err := os.ReadFile(filepath.Join(dir, "status")); err == nil && strings.EqualFold(strings.TrimSpace(string(st)), "Discharging") {
				discharging = true
			}
		}
	}
	return hasBattery && discharging && !acOnline
}
