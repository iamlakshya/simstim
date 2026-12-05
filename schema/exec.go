package schema

import "time"

// APILevel is the machine contract level advertised to PATH plugins and laptop
// hooks via <BRAND>_API_LEVEL (decision 0066, 0068).
const APILevel = 1

// ProviderJobHost identifies the target host in a ProviderJob.
type ProviderJobHost struct {
	Name   string            `json:"name" jsonschema:"Saved host name."`
	SSH    string            `json:"ssh" jsonschema:"SSH target from hosts.toml."`
	Labels map[string]string `json:"labels,omitempty" jsonschema:"User-defined host labels from hosts.toml."`
}

// ProviderJob is the JSON job written to a host provider script's stdin for
// start, stop or status actions (examples/providers).
type ProviderJob struct {
	V      int             `json:"v" jsonschema:"Schema version number (1)."`
	Action string          `json:"action" jsonschema:"Lifecycle action requested: start, stop or status."`
	Host   ProviderJobHost `json:"host" jsonschema:"Target host settings passed to the script."`
}

// AlertEventSession identifies the session that raised an AlertEvent.
type AlertEventSession struct {
	ID    string `json:"id" jsonschema:"Immutable session identifier."`
	Name  string `json:"name" jsonschema:"Session display name."`
	Agent string `json:"agent" jsonschema:"Agent kind such as claude, codex or shell."`
	Dir   string `json:"dir" jsonschema:"Session working folder path."`
}

// AlertEvent is the JSON event delivered to alert command destinations, laptop
// hooks (one JSON line on stdin), and JSON webhook destinations (HTTP POST body).
type AlertEvent struct {
	V          int               `json:"v" jsonschema:"Schema version number (1)."`
	Event      string            `json:"event" jsonschema:"Alert event kind such as needs_input, turn_done, failed, oom or test."`
	Host       string            `json:"host" jsonschema:"Host name where the event occurred."`
	Session    AlertEventSession `json:"session" jsonschema:"Session associated with the alert."`
	Time       time.Time         `json:"time" jsonschema:"UTC timestamp when the event occurred (RFC 3339)."`
	ExitCode   *int              `json:"exit_code,omitempty" jsonschema:"Process exit code when the session program ended."`
	Signal     string            `json:"signal,omitempty" jsonschema:"Terminating signal name when the session program ended by signal."`
	Detail     string            `json:"detail,omitempty" jsonschema:"Agent question or screen snippet, included only when detail is enabled."`
	DetailFrom string            `json:"detail_from,omitempty" jsonschema:"Origin of detail text, such as guest for walled sessions."`
	Reason     string            `json:"reason,omitempty" jsonschema:"Cause of a sandbox stop or error, such as max_run, idle_stop or stop."`
	Summary    string            `json:"summary" jsonschema:"One-line human-readable summary of the event."`
}
