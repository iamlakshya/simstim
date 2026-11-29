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
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

// powerSupplyRoot is overridden in tests to test on-battery detection.
var powerSupplyRoot = "/sys/class/power_supply"

// Facts answers host.facts: a fast, read-only snapshot of this host's wall
// level, free room, pressure, cached images and health (isolation spec 14.10.2).
func Facts() api.HostFacts {
	memTotal := MemTotal()
	memForSessions := memoryMaxFor(memTotal)
	memAvail := meminfoBytes("MemAvailable:")
	reserved, sandboxes := liveSandboxFootprint()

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
	cpuPSI := readPressure(filepath.Join(procRoot, "pressure", "cpu")).some.avg10
	onBattery := hostOnBattery()

	level, probes := factsWallLevel()
	f := api.HostFacts{
		At:             time.Now().UTC(),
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
	f.Draining, f.Health = factsHealth(memPSI, onBattery, probes)
	return f
}

func factsHealth(memPSI float64, onBattery bool, probes []wall.Probe) (draining string, health []api.Health) {
	if mark, ok := readDrainMark(); ok {
		draining = mark.Reason
		health = append(health, api.Health{
			ID:       "drain",
			Severity: "blocks_new",
			Text:     "host is draining (" + mark.Reason + ")",
			Try:      "undrain the host or pick another host",
		})
	}
	if memPSI >= 10 {
		health = append(health, api.Health{
			ID:       "memory-pressure",
			Severity: "warn",
			Text:     "memory pressure is elevated",
		})
	}
	if onBattery {
		health = append(health, api.Health{
			ID:       "on-battery",
			Severity: "warn",
			Text:     "host is running on battery",
		})
	}
	for _, wp := range probes {
		if wp.Level == wall.MicroVM && !wp.OK && strings.Contains(wp.Reason, "not installed in the artefact store") {
			health = append(health, api.Health{
				ID:       "runtime-missing",
				Severity: "blocks_new",
				Level:    api.LevelMicroVM,
				Text:     wp.Reason,
				Try:      wp.Fix,
			})
			break
		}
	}
	return draining, health
}

func factsWallLevel() (string, []wall.Probe) {
	probes, ok := wall.ReadCache(paths.WallProbes(), BootID(), version.Version)
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		probes = wall.ProbeAll(ctx)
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

func liveSandboxFootprint() (reserved int64, count int) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return 0, 0
	}
	boot := BootID()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil || m == nil || m.SandboxOf != "" {
			continue
		}
		if m.Wall == nil || m.Wall.Driver == "" || m.Wall.Driver == api.LevelNone {
			continue
		}
		if boot != "" && m.Run.BootID != "" && m.Run.BootID != boot {
			continue
		}
		if !alive(m.ID) {
			continue
		}
		count++
		mem := m.Limits.MemoryMax
		if mem <= 0 {
			mem = m.Limits.MemoryAsked
		}
		if mem > 0 {
			reserved += mem
		}
	}
	return reserved, count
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
