package schema

import "time"

// Health is one structured host health item (isolation spec 14.11.1, 14.15).
type Health struct {
	ID       string `json:"id" jsonschema:"Stable health item identifier."`
	Severity string `json:"severity" jsonschema:"Health severity: ok, warn or blocks_new."`
	Text     string `json:"text" jsonschema:"Human-readable health description."`
	Try      string `json:"try,omitempty" jsonschema:"Suggested next step to resolve the issue."`
	Level    string `json:"level,omitempty" jsonschema:"Optional wall level blocked by this item."`
}

// DrainState describes a host's active drain mark (isolation spec 14.11.3).
type DrainState struct {
	Draining bool       `json:"draining" jsonschema:"Whether the host is draining new sandboxes."`
	Reason   string     `json:"reason,omitempty" jsonschema:"Reason the host is draining."`
	Since    *time.Time `json:"since,omitempty" jsonschema:"UTC timestamp when draining started."`
}
