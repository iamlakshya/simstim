package api

import "time"

// FeatureDrain is the bridge feature for host.drain (isolation spec 14.11.3).
const FeatureDrain = "drain"

// Health severities for host health items (isolation spec 14.11.1, 14.15).
const (
	HealthOK        = "ok"
	HealthWarn      = "warn"
	HealthBlocksNew = "blocks_new"
)

// DrainArgs asks a host to turn draining on with a reason, or off
// (isolation spec 14.11.3).
type DrainArgs struct {
	On     bool   `json:"on"`
	Reason string `json:"reason,omitempty"`
}

// DrainResult reports a host's drain state after host.drain or in host info.
type DrainResult struct {
	Draining bool       `json:"draining"`
	Reason   string     `json:"reason,omitempty"`
	Since    *time.Time `json:"since,omitempty"`
}

// HealthSeverityRank orders health severities from most severe to least severe
// (blocks_new < warn < ok).
func HealthSeverityRank(severity string) int {
	switch severity {
	case HealthBlocksNew:
		return 0
	case HealthWarn:
		return 1
	case HealthOK:
		return 2
	default:
		return 3
	}
}
