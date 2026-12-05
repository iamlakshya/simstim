package client

import (
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// HostPrepared caches the sandbox level and host facts measured at the last
// `host add` or `host prepare` (isolation spec 8.4). The client probes again
// when it is missing.
type HostPrepared struct {
	// Level records the wall level proven at the last prepare ("none",
	// "process", "gvisor" or "microvm").
	Level string `toml:"level,omitempty"`
	// LevelAfterRoot records the wall level reachable after the host's root step.
	LevelAfterRoot string `toml:"level_after_root,omitempty"`
	// Runtime names the installed runtime label, such as "2026.11.0".
	Runtime string `toml:"runtime,omitempty"`
	// Arch names the host CPU architecture ("amd64" or "arm64").
	Arch string `toml:"arch,omitempty"`
	// MemTotal records the host's total memory in bytes at prepare time.
	MemTotal int64 `toml:"mem_total,omitempty"`
	// PreparedAt records the UTC timestamp of the last sandbox prepare.
	PreparedAt time.Time `toml:"prepared_at,omitempty"`
}

// CleanPrepareResult scrubs control characters from remote PrepareResult fields.
func CleanPrepareResult(r api.PrepareResult) api.PrepareResult {
	r.Level = CleanLine(r.Level)
	r.Driver = CleanLine(r.Driver)
	r.Runtime = CleanLine(r.Runtime)
	r.Arch = CleanLine(r.Arch)
	return r
}
