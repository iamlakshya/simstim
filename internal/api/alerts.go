package api

import "time"

// AlertsConfig is a host's alerts file (alerts.toml): which session events to
// send, and where. An empty field takes its default.
type AlertsConfig struct {
	// Events lists the events to send, for example ["needs_input", "failed"].
	Events []string `json:"events,omitempty" toml:"events,omitempty"`
	// Delay is how long needs_input waits before it is sent, as "10s".
	Delay string `json:"delay,omitempty" toml:"delay,omitempty"`
	// MinTurn is the shortest turn that sends turn_done, as "60s".
	MinTurn string `json:"min_turn,omitempty" toml:"min_turn,omitempty"`
	// Detail adds the agent's question to events. It is off by default,
	// because the question can hold code.
	Detail *bool `json:"detail,omitempty" toml:"detail,omitempty"`
	// QuietWhenTyping drops needs_input when an attached client typed during
	// the delay. It is on by default.
	QuietWhenTyping *bool `json:"quiet_when_typing,omitempty" toml:"quiet_when_typing,omitempty"`
	// Destinations are where events go. There is no default destination.
	Destinations []AlertDestination `json:"destinations,omitempty" toml:"destination,omitempty"`
}

// AlertDestination is one place events go: a command, an ntfy topic or a webhook.
type AlertDestination struct {
	// Type is "command", "ntfy" or "webhook".
	Type string `json:"type" toml:"type"`
	// Events, when set, replaces the global list for this destination.
	Events []string `json:"events,omitempty" toml:"events,omitempty"`
	// Run is the command line of a command destination, run with sh -c. It
	// gets the event as JSON on stdin and as environment variables.
	Run string `json:"run,omitempty" toml:"run,omitempty"`
	// URL is the ntfy topic or the webhook address.
	URL string `json:"url,omitempty" toml:"url,omitempty"`
	// Token is an ntfy access token, sent as a bearer token.
	Token string `json:"token,omitempty" toml:"token,omitempty"`
	// TokenFile is a file that holds the ntfy token. Only its owner may read it.
	TokenFile string `json:"token_file,omitempty" toml:"token_file,omitempty"`
	// Priority is the ntfy priority: 1 to 5, or min, low, default, high, urgent.
	Priority string `json:"priority,omitempty" toml:"priority,omitempty"`
	// Click is an optional link opened when a user taps an ntfy alert,
	// such as "ssh://me@my-vps.example.com" to open a phone SSH app.
	Click string `json:"click,omitempty" toml:"click,omitempty"`
	// Format is the webhook's body: "json" (the event), "slack" or "discord".
	Format string `json:"format,omitempty" toml:"format,omitempty"`
	// Headers are extra HTTP headers for a webhook.
	Headers map[string]string `json:"headers,omitempty" toml:"headers,omitempty"`
}

// AlertsInfo describes a host's alerts file.
type AlertsInfo struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	// Config is the file's config, with its defaults filled in and its
	// secrets hidden.
	Config *AlertsConfig `json:"config,omitempty"`
	// Error says why the file cannot be used, and Hint what to do about it.
	Error string `json:"error,omitempty"`
	Hint  string `json:"hint,omitempty"`
}

// AlertsSetArgs writes a host's alerts file.
type AlertsSetArgs struct {
	Config AlertsConfig `json:"config"`
	// Add keeps the file's destinations and adds Config's, and changes only
	// the settings Config sets. Without it, Config replaces the whole file.
	Add bool `json:"add,omitempty"`
}

// AlertsTestArgs sends a test event to every destination.
type AlertsTestArgs struct {
	// Event is the kind of event to send; "test" when empty.
	Event string `json:"event,omitempty"`
}

// AlertResult is what one destination did with an event.
type AlertResult struct {
	Type   string `json:"type"`
	Target string `json:"target"` // the address with its secret parts hidden, or the command
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	MS     int64  `json:"ms"`
}

// AlertsLogArgs asks for the newest lines of the delivery log.
type AlertsLogArgs struct {
	Lines int `json:"lines,omitempty"`
}

// AlertLogEntry is one line of a host's alert delivery log.
type AlertLogEntry struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"`
	Session string    `json:"session,omitempty"` // the session's name
	ID      string    `json:"id,omitempty"`      // the session's ID
	Type    string    `json:"type,omitempty"`    // the destination's type
	Target  string    `json:"target,omitempty"`  // the address with its secret parts hidden
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Skipped string    `json:"skipped,omitempty"` // why the event was not sent
	MS      int64     `json:"ms,omitempty"`
	Output  string    `json:"output,omitempty"` // a command's output, cut short
}

// AlertEventKind describes one configurable host alert event kind shared by
// the CLI help, shell completion, and host alert dispatcher.
type AlertEventKind struct {
	Name    string
	Summary string
}

var alertEventKinds = []AlertEventKind{
	{Name: "needs_input", Summary: "Agent is waiting for input"},
	{Name: "turn_done", Summary: "Agent finished a turn"},
	{Name: "exited", Summary: "Agent exited"},
	{Name: "failed", Summary: "Agent failed"},
	{Name: "oom", Summary: "Session hit its memory cap"},
	{Name: "memory", Summary: "Session memory warning"},
	{Name: "started", Summary: "Session started"},
	{Name: "restored", Summary: "Session restored after restart"},
	{Name: "link_silent", Summary: "Guest init stopped sending heartbeats"},
	{Name: "model_budget", Summary: "Session reached its model token budget"},
	{Name: "disk_full", Summary: "Session exceeded disk cap or host disk is low"},
	{Name: "wall_downgraded", Summary: "Session started below its host's wall floor"},
	{Name: "egress_blocked", Summary: "Outbound request blocked or held"},
	{Name: "secret_minted", Summary: "Bound host returned a new credential"},
	{Name: "secret_exposed", Summary: "Walled session started with an exposed secret"},
	{Name: "secret_misuse", Summary: "Sentinel, foreign credential or decoy used"},
	{Name: "sandbox_ready", Summary: "Sandbox started and guest init answered"},
	{Name: "sandbox_stopped", Summary: "Sandbox stopped"},
	{Name: "sandbox_error", Summary: "Sandbox failed to start or wall failed"},
	{Name: "health_degraded", Summary: "Host health degraded"},
	{Name: "health_recovered", Summary: "Host health recovered"},
	{Name: "setup_done", Summary: "Repository setup script finished"},
	{Name: "setup_failed", Summary: "Repository setup script failed"},
}

// AlertEventKinds returns a copy of the configurable alert event catalogue.
func AlertEventKinds() []AlertEventKind {
	out := make([]AlertEventKind, len(alertEventKinds))
	copy(out, alertEventKinds)
	return out
}

// AlertEventNames returns the configurable alert event names in catalogue order.
func AlertEventNames() []string {
	out := make([]string, len(alertEventKinds))
	for i, k := range alertEventKinds {
		out[i] = k.Name
	}
	return out
}
