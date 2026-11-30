package schema

import "time"

// AlertDestination describes one host alert destination.
type AlertDestination struct {
	Type      string            `json:"type" jsonschema:"Destination type: command, ntfy or webhook."`
	Events    []string          `json:"events,omitempty" jsonschema:"Event filter for this destination."`
	Run       string            `json:"run,omitempty" jsonschema:"Command line for command destinations."`
	URL       string            `json:"url,omitempty" jsonschema:"Topic or webhook URL."`
	Token     string            `json:"token,omitempty" jsonschema:"Redacted token marker when configured."`
	TokenFile string            `json:"token_file,omitempty" jsonschema:"Token file path on the host."`
	Priority  string            `json:"priority,omitempty" jsonschema:"ntfy priority level."`
	Click     string            `json:"click,omitempty" jsonschema:"Optional URI opened when tapping an ntfy alert."`
	Format    string            `json:"format,omitempty" jsonschema:"Webhook format: json, slack, discord or otlp."`
	Headers   map[string]string `json:"headers,omitempty" jsonschema:"Extra webhook HTTP headers."`
}

// AlertsConfig describes a host's parsed alerts.toml configuration.
type AlertsConfig struct {
	Events          []string           `json:"events,omitempty" jsonschema:"Enabled alert event kinds."`
	Delay           string             `json:"delay,omitempty" jsonschema:"Delay before sending needs_input alerts."`
	MinTurn         string             `json:"min_turn,omitempty" jsonschema:"Minimum turn duration for turn_done alerts."`
	Detail          *bool              `json:"detail,omitempty" jsonschema:"Whether agent questions are included."`
	QuietWhenTyping *bool              `json:"quiet_when_typing,omitempty" jsonschema:"Whether alerts pause while typing."`
	Destinations    []AlertDestination `json:"destinations,omitempty" jsonschema:"Configured alert destinations."`
}

// AlertsInfo describes a host's alerts file state.
type AlertsInfo struct {
	Path   string        `json:"path" jsonschema:"Path to alerts.toml on the host."`
	Exists bool          `json:"exists" jsonschema:"Whether alerts.toml exists."`
	Config *AlertsConfig `json:"config,omitempty" jsonschema:"Effective alerts configuration."`
	Error  string        `json:"error,omitempty" jsonschema:"Error if alerts.toml could not be loaded."`
	Hint   string        `json:"hint,omitempty" jsonschema:"Suggested fix for a broken alerts file."`
}

// AlertLogEntry is one alert delivery record nested inside HostAlertsResult.
type AlertLogEntry struct {
	Time    time.Time `json:"time" jsonschema:"UTC timestamp of delivery attempt."`
	Event   string    `json:"event" jsonschema:"Event kind."`
	Session string    `json:"session,omitempty" jsonschema:"Session name."`
	ID      string    `json:"id,omitempty" jsonschema:"Session identifier."`
	Type    string    `json:"type,omitempty" jsonschema:"Destination type."`
	Target  string    `json:"target,omitempty" jsonschema:"Redacted destination target."`
	OK      bool      `json:"ok" jsonschema:"Whether delivery succeeded."`
	Error   string    `json:"error,omitempty" jsonschema:"Delivery error message."`
	Skipped string    `json:"skipped,omitempty" jsonschema:"Reason the alert was skipped."`
	MS      int64     `json:"ms,omitempty" jsonschema:"Delivery latency in milliseconds."`
	Output  string    `json:"output,omitempty" jsonschema:"Truncated command destination output."`
}

// AlertLogItem is one top-level item in the array returned by
// `host alerts log --json`.
type AlertLogItem struct {
	V       int       `json:"v" jsonschema:"Schema version number (1)."`
	Time    time.Time `json:"time" jsonschema:"UTC timestamp of delivery attempt."`
	Event   string    `json:"event" jsonschema:"Event kind."`
	Session string    `json:"session,omitempty" jsonschema:"Session name."`
	ID      string    `json:"id,omitempty" jsonschema:"Session identifier."`
	Type    string    `json:"type,omitempty" jsonschema:"Destination type."`
	Target  string    `json:"target,omitempty" jsonschema:"Redacted destination target."`
	OK      bool      `json:"ok" jsonschema:"Whether delivery succeeded."`
	Error   string    `json:"error,omitempty" jsonschema:"Delivery error message."`
	Skipped string    `json:"skipped,omitempty" jsonschema:"Reason the alert was skipped."`
	MS      int64     `json:"ms,omitempty" jsonschema:"Delivery latency in milliseconds."`
	Output  string    `json:"output,omitempty" jsonschema:"Truncated command destination output."`
}

// HostAlertsResult is the output of `host alerts --json`.
type HostAlertsResult struct {
	V      int             `json:"v" jsonschema:"Schema version number (1)."`
	Alerts AlertsInfo      `json:"alerts" jsonschema:"Host alerts configuration and file status."`
	Log    []AlertLogEntry `json:"log" jsonschema:"Recent alert delivery entries."`
}
