package api

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// FeatureDrain is the bridge feature for host.drain (isolation spec 14.11.3).
const FeatureDrain = "drain"

// DrainReasonPurge is the reserved drain reason written during host.purge, and
// MaxDrainReasonRunes is the maximum rune length allowed for a drain reason.
const (
	DrainReasonPurge    = "purge"
	MaxDrainReasonRunes = 200
)

// DrainReasonIssue describes why a host drain reason failed validation.
type DrainReasonIssue struct {
	Message      string
	ExampleValue string
}

// ValidateDrainReason trims and validates a non-"off" host drain reason
// (isolation spec 14.11.3). Both the CLI and the host helper call it so client
// pre-flight checks and host enforcement cannot drift.
func ValidateDrainReason(raw string) (string, *DrainReasonIssue) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", &DrainReasonIssue{
			Message:      "drain needs a reason, or off to clear it",
			ExampleValue: "reboot",
		}
	}
	if strings.EqualFold(trimmed, DrainReasonPurge) {
		return "", &DrainReasonIssue{
			Message:      fmt.Sprintf("drain reason %q is reserved for host purge", DrainReasonPurge),
			ExampleValue: "maintenance",
		}
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", &DrainReasonIssue{
				Message:      "drain reason cannot hold control characters",
				ExampleValue: "reboot",
			}
		}
	}
	if utf8.RuneCountInString(trimmed) > MaxDrainReasonRunes {
		return "", &DrainReasonIssue{
			Message:      fmt.Sprintf("drain reason is too long (at most %d characters)", MaxDrainReasonRunes),
			ExampleValue: "reboot",
		}
	}
	return trimmed, nil
}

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
