package api

import (
	"strings"
	"time"
)

// FeatureFacts is the bridge feature for host.facts (isolation spec 14.10.2).
const FeatureFacts = "facts"

// Error codes for placement, admission and runtimes (isolation spec 14.15).
const (
	CodeNoRoom          = "no_room"
	CodeDraining        = "draining"
	CodeLevelBelow      = "level_below"
	CodeRuntimeMissing  = "runtime_missing"
	CodeUnsaved         = "unsaved"
	CodeLauncherRefused = "launcher_refused"
)

// Need describes what a new sandbox asks of a host (isolation spec 14.10.2, 14.15).
type Need struct {
	Memory   int64    `json:"memory"`
	CPUs     int      `json:"cpus,omitempty"`
	Disk     int64    `json:"disk,omitempty"`
	Arch     string   `json:"arch,omitempty"`
	MinLevel string   `json:"min_level,omitempty"`
	Image    string   `json:"image,omitempty"`
	Runtime  []string `json:"runtime,omitempty"` // digests from the client's release manifest
}

// Health is one item of a host's health report (isolation spec 14.11.1, 14.15).
type Health struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // ok, warn or blocks_new
	Text     string `json:"text"`
	Try      string `json:"try,omitempty"`
	Level    string `json:"level,omitempty"` // optional wall level this item applies to (empty = all levels)
}

// HostFacts is the answer to host.facts (isolation spec 14.10.2).
// It is read-only and never holds a secret.
type HostFacts struct {
	At             time.Time `json:"at"`
	BootID         string    `json:"boot_id,omitempty"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	Level          string    `json:"level"`
	CPUs           int       `json:"cpus"`
	MemTotal       int64     `json:"mem_total"`
	MemForSessions int64     `json:"mem_for_sessions"`
	MemReserved    int64     `json:"mem_reserved"`
	Room           int64     `json:"room"`
	MemAvailable   int64     `json:"mem_available"`
	PressureMem    float64   `json:"pressure_mem"`
	PressureCPU    float64   `json:"pressure_cpu"`
	DiskFree       int64     `json:"disk_free"`
	Sandboxes      int       `json:"sandboxes"`
	Images         []string  `json:"images,omitempty"`
	Runtimes       []string  `json:"runtimes,omitempty"`
	OnBattery      bool      `json:"on_battery,omitempty"`
	Draining       string    `json:"draining,omitempty"`
	Health         []Health  `json:"health,omitempty"`
}

// HealthBlocksLevel reports whether health item h blocks starting a new sandbox
// at needLevel (isolation spec 14.10.5, 14.11.1). A blocks_new item scoped to a
// stronger level (such as microvm) does not block a weaker request (such as gvisor).
func HealthBlocksLevel(h Health, needLevel string) bool {
	if h.Severity != "blocks_new" {
		return false
	}
	scope := strings.ToLower(strings.TrimSpace(h.Level))
	if scope == "" {
		switch strings.ToLower(strings.TrimSpace(h.ID)) {
		case "runtime-missing", "kvm-gone", "kvm-stale", "vmm-missing", "vm-crashed":
			scope = LevelMicroVM
		}
	}
	if scope == "" {
		return true
	}
	need := strings.ToLower(strings.TrimSpace(needLevel))
	if need == "" {
		return true
	}
	scopeRank := WallLevelRank(CanonicalWallLevel(scope))
	needRank := WallLevelRank(CanonicalWallLevel(need))
	if scopeRank < 0 || needRank < 0 {
		return true
	}
	return needRank >= scopeRank
}
