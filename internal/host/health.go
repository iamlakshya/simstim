package host

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
)

const (
	memPressureWarnAvg10 = 10.0
	vmCrashWindow        = 24 * time.Hour
)

// Test hooks for CollectHealth.
var (
	rebootRequiredPath = "/var/run/reboot-required"
	healthDiskUsage    = DiskUsage
	healthNow          = time.Now
)

// VMCrashRecord summarises a microvm session that ended with a VMM error.
type VMCrashRecord struct {
	SessionID string
	Name      string
	Since     time.Time
	Reason    string
}

// HealthInput holds the host-observable inputs used to compute host health
// items (isolation spec 14.11.1). Keeping evaluation pure allows deterministic
// fixture testing without touching /proc, /var/run or systemd.
type HealthInput struct {
	Now             time.Time
	Drain           *DrainMark
	RebootRequired  bool
	DiskAvail       int64
	DiskTotal       int64
	LargestImage    int64
	MemPSI          float64 // /proc/pressure/memory some avg10
	RecentVMCrashes []VMCrashRecord
	SystemdUser     bool
	LingerOn        bool
	RuntimePins     []supply.RuntimePinAge
}

// CollectHealth inspects this host and returns its current health items.
func CollectHealth() []api.Health {
	sd := SystemdUser()
	linger := false
	if sd {
		linger = lingerOn()
	}
	return CollectHealthWith(sd, linger)
}

// CollectHealthWith inspects this host using already-probed systemd and linger
// state, avoiding duplicate loginctl calls during host.Doctor().
func CollectHealthWith(sd, linger bool) []api.Health {
	diskDir := existingAncestor(paths.DataDir())
	memPSI := readPressure(filepath.Join(procRoot, "pressure", "memory")).some.avg10
	_, items := collectHealthSnapshot(diskDir, memPSI, sd, linger)
	return items
}

// collectHealthSnapshot is the single host health collector shared by
// CollectHealthWith and factsHealth so doctor and host.facts agree on every
// health check, including linger and unreadable drain marks.
func collectHealthSnapshot(diskDir string, memPSI float64, sd, linger bool) (draining string, items []api.Health) {
	now := healthNow().UTC()
	var drain *DrainMark
	var drainErr error
	if m, ok, err := readDrainMark(); err != nil {
		drainErr = err
		draining = "unreadable drain mark"
	} else if ok {
		drain = &m
		draining = m.Reason
	}
	avail, total, _ := healthDiskUsage(diskDir)
	pins, pinErr := supply.DefaultRuntimePins()
	items = EvaluateHealth(HealthInput{
		Now:             now,
		Drain:           drain,
		RebootRequired:  exists(rebootRequiredPath),
		DiskAvail:       avail,
		DiskTotal:       total,
		LargestImage:    largestStoredImageBytes(),
		MemPSI:          memPSI,
		RecentVMCrashes: recentVMCrashes(now),
		SystemdUser:     sd,
		LingerOn:        linger,
		RuntimePins:     pins,
	})
	if drainErr != nil {
		items = append(items, api.Health{
			ID:       "drain",
			Severity: api.HealthBlocksNew,
			Text:     "drain mark is unreadable: " + drainErr.Error(),
			Try:      "Inspect or remove " + paths.DrainFile() + " on the host.",
		})
	}
	if pinErr != nil {
		items = append(items, api.Health{
			ID:       "runtime-pins",
			Severity: api.HealthWarn,
			Text:     pinErr.Error(),
			Try:      "Update " + brand.Name + " and run " + brand.Name + " host upgrade <host>.",
		})
	}
	sortHealth(items)
	return draining, items
}

// EvaluateHealth turns host-observable health facts into sorted api.Health
// items (isolation spec 14.11.1).
func EvaluateHealth(in HealthInput) []api.Health {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var items []api.Health
	if h, ok := evalDrainHealth(in.Drain); ok {
		items = append(items, h)
	}
	if in.RebootRequired {
		items = append(items, api.Health{
			ID:       "reboot",
			Severity: api.HealthWarn,
			Text:     "host needs a reboot (/var/run/reboot-required)",
			Try:      "Drain the host, restart it, then clear the drain mark.",
		})
	}
	if h, ok := evalDiskLowHealth(in.DiskAvail, in.DiskTotal, in.LargestImage); ok {
		items = append(items, h)
	}
	if in.MemPSI >= memPressureWarnAvg10 {
		items = append(items, api.Health{
			ID:       "memory-pressure",
			Severity: api.HealthWarn,
			Text:     fmt.Sprintf("memory pressure is high (some avg10 %.1f%%)", in.MemPSI),
			Try:      "Stop idle sessions on this host.",
		})
	}
	if h, ok := evalVMCrashedHealth(in.RecentVMCrashes, now); ok {
		items = append(items, h)
	}
	if in.SystemdUser && !in.LingerOn {
		items = append(items, api.Health{
			ID:       "linger",
			Severity: api.HealthWarn,
			Text:     "linger is off; sessions stop when you log out",
			Try:      "loginctl enable-linger $USER",
		})
	}
	if h, ok := evalRuntimeEOLHealth(in.RuntimePins, now); ok {
		items = append(items, h)
	}
	sortHealth(items)
	return items
}

func evalDrainHealth(m *DrainMark) (api.Health, bool) {
	if m == nil || strings.TrimSpace(m.Reason) == "" {
		return api.Health{}, false
	}
	if m.Reason == DrainReasonPurge {
		return api.Health{
			ID:       "drain",
			Severity: api.HealthBlocksNew,
			Text:     "host is being purged",
			Try:      "Wait for the purge to finish.",
		}, true
	}
	return api.Health{
		ID:       "drain",
		Severity: api.HealthBlocksNew,
		Text:     fmt.Sprintf("draining (%s)", api.CleanText(m.Reason, 200)),
		Try:      brand.Name + " host set <host> drain=off",
	}, true
}

func evalDiskLowHealth(avail, total, largestImage int64) (api.Health, bool) {
	if largestImage > 0 && avail < largestImage {
		return api.Health{
			ID:       "disk-low",
			Severity: api.HealthBlocksNew,
			Text:     fmt.Sprintf("free disk (%s) is below the largest stored image (%s)", gibText(avail), gibText(largestImage)),
			Try:      fmt.Sprintf("Run `%s prune` or remove unused images with `%s image rm`.", brand.Name, brand.Name),
		}, true
	}
	if largestImage > 0 && avail < 2*largestImage {
		return api.Health{
			ID:       "disk-low",
			Severity: api.HealthWarn,
			Text:     fmt.Sprintf("free disk (%s) is below twice the largest stored image (%s)", gibText(avail), gibText(largestImage)),
			Try:      fmt.Sprintf("Run `%s prune` or remove unused images with `%s image rm`.", brand.Name, brand.Name),
		}, true
	}
	if total > 0 && avail >= 0 && avail*10 < total {
		return api.Health{
			ID:       "disk-low",
			Severity: api.HealthWarn,
			Text:     fmt.Sprintf("free disk is below 10%% (%s free of %s)", gibText(avail), gibText(total)),
			Try:      fmt.Sprintf("Run `%s prune` or free disk space on the host.", brand.Name),
		}, true
	}
	return api.Health{}, false
}

func evalVMCrashedHealth(crashes []VMCrashRecord, now time.Time) (api.Health, bool) {
	var recent []VMCrashRecord
	for _, c := range crashes {
		if c.Since.IsZero() {
			continue
		}
		age := now.Sub(c.Since)
		if age >= -time.Minute && age <= vmCrashWindow {
			recent = append(recent, c)
		}
	}
	if len(recent) == 0 {
		return api.Health{}, false
	}
	sort.Slice(recent, func(i, j int) bool {
		return recent[i].Since.After(recent[j].Since)
	})
	first := recent[0]
	label := api.CleanText(first.Name, 80)
	if label == "" {
		label = api.CleanText(first.SessionID, 80)
	}
	text := fmt.Sprintf("microvm session %s ended with a VMM error in the last 24h", label)
	if len(recent) > 1 {
		text = fmt.Sprintf("%d microvm sessions ended with a VMM error in the last 24h (latest: %s)", len(recent), label)
	}
	try := brand.Name + " show <host>/" + api.CleanText(first.SessionID, 80)
	if first.SessionID == "" {
		try = brand.Name + " host doctor <host>"
	}
	return api.Health{
		ID:       "vm-crashed",
		Severity: api.HealthWarn,
		Text:     text,
		Try:      try,
	}, true
}

func evalRuntimeEOLHealth(pins []supply.RuntimePinAge, now time.Time) (api.Health, bool) {
	var past []string
	for _, pin := range pins {
		detail, eolPast, ok := supply.FormatPinAge(pin, now)
		if ok && eolPast {
			past = append(past, detail)
		}
	}
	if len(past) == 0 {
		return api.Health{}, false
	}
	return api.Health{
		ID:       "runtime-eol",
		Severity: api.HealthWarn,
		Text:     strings.Join(past, "; "),
		Try:      "Update " + brand.Name + " and run " + brand.Name + " host upgrade <host>.",
	}, true
}

func largestStoredImageBytes() int64 {
	imgs, err := ListImages()
	if err != nil {
		return 0
	}
	var largest int64
	for _, img := range imgs {
		if img.Size > largest {
			largest = img.Size
		}
	}
	return largest
}

func recentVMCrashes(now time.Time) []VMCrashRecord {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return nil
	}
	var out []VMCrashRecord
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil || m == nil || m.SandboxOf != "" {
			continue
		}
		if (!isMicroVM(m) && (m.Wall == nil || m.Wall.Level != api.LevelMicroVM)) || m.Status.State != StateErrored || m.Status.Since.IsZero() {
			continue
		}
		if m.Status.Claimed || m.Status.Source == "guest" || m.Status.Source == "host" || api.IsStatusSequenceSource(m.Status.Source) {
			continue
		}
		if m.Status.Reason == "oom" || m.Status.Reason == api.ReasonChildOOM || m.Status.Reason == "disk_full" {
			continue
		}
		age := now.Sub(m.Status.Since)
		if age < -time.Minute || age > vmCrashWindow {
			continue
		}
		out = append(out, VMCrashRecord{
			SessionID: m.ID,
			Name:      m.Name,
			Since:     m.Status.Since,
			Reason:    m.Status.Reason,
		})
	}
	return out
}

func sortHealth(items []api.Health) {
	sort.Slice(items, func(i, j int) bool {
		ri, rj := api.HealthSeverityRank(items[i].Severity), api.HealthSeverityRank(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return items[i].ID < items[j].ID
	})
}
