package schema

// SessionLogEntry is one redacted log entry returned by `logs --json` and
// `logs --follow --json`. It merges holder, supervisor and setup logs and
// never holds the agent's own output.
type SessionLogEntry struct {
	V       int               `json:"v" jsonschema:"Schema version number (1)."`
	Time    string            `json:"time,omitempty" jsonschema:"RFC 3339 timestamp of the log entry, when recorded."`
	Source  string            `json:"source" jsonschema:"Log source: holder, supervisor or setup."`
	Level   string            `json:"level,omitempty" jsonschema:"Log level such as debug, info, warn or error."`
	Message string            `json:"message" jsonschema:"Redacted log message text."`
	Fields  map[string]string `json:"fields,omitempty" jsonschema:"Structured key-value details recorded with the log line."`
}
