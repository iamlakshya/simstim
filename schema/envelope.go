package schema

import (
	"encoding/json"

	"github.com/google/jsonschema-go/jsonschema"
)

// ErrorLine is the one-line JSON object written to stderr when a command fails
// with --json (cli-spec 7.4).
type ErrorLine struct {
	V     int   `json:"v" jsonschema:"Schema version number (1)."`
	Error Error `json:"error" jsonschema:"Structured error details."`
}

// Error is the shared error payload across CLI stderr lines, batch items and
// future stdio/MCP error responses.
type Error struct {
	Code        string          `json:"code" jsonschema:"Stable machine-readable error code."`
	Kind        string          `json:"kind" jsonschema:"Error category: failed, usage, not_found, needs_answer, refused, timeout or cancelled."`
	Message     string          `json:"message" jsonschema:"Human-readable error message without the Error: prefix."`
	Try         string          `json:"try,omitempty" jsonschema:"Next command or step to try."`
	Exit        int             `json:"exit" jsonschema:"Process exit code corresponding to kind."`
	Suggestions []string        `json:"suggestions,omitempty" jsonschema:"Closest valid names when an input was mistyped."`
	Data        json.RawMessage `json:"data,omitempty" jsonschema:"Optional structured error data."`
}

// NeedsAnswerData is the structured JSON payload carried in Error.Data when
// Kind or Code is "needs_answer" (exit code 4, decision 0066 and 0069).
type NeedsAnswerData struct {
	QuestionID string   `json:"question_id,omitempty" jsonschema:"Stable question identifier from the prompt table."`
	Command    string   `json:"command,omitempty" jsonschema:"CLI command that asked the question."`
	Field      string   `json:"field,omitempty" jsonschema:"JSON-RPC parameter field to populate when retrying."`
	Flag       string   `json:"flag,omitempty" jsonschema:"CLI flag corresponding to field."`
	AnswerKind string   `json:"answer_kind,omitempty" jsonschema:"Answer shape: bool, string or choice."`
	Need       string   `json:"need,omitempty" jsonschema:"Short phrase describing what input is needed."`
	Target     string   `json:"target,omitempty" jsonschema:"Target resource name (for example a host name to confirm)."`
	Choices    []string `json:"choices,omitempty" jsonschema:"Allowed choices when answer_kind is choice."`
}

// WarningLine is one JSON line written to stderr for warnings, notes and
// deprecation notices when --json is active (cli-spec 7.4).
type WarningLine struct {
	V       int     `json:"v" jsonschema:"Schema version number (1)."`
	Warning Warning `json:"warning" jsonschema:"Structured warning details."`
}

// Warning is one warning or deprecation notice payload.
type Warning struct {
	Code         string `json:"code" jsonschema:"Stable warning code."`
	Message      string `json:"message" jsonschema:"Plain-English warning message."`
	New          string `json:"new,omitempty" jsonschema:"Replacement form for a deprecated command, flag or key."`
	Old          string `json:"old,omitempty" jsonschema:"Deprecated form that triggered the warning."`
	UntilDate    string `json:"until_date,omitempty" jsonschema:"Earliest removal date in YYYY-MM-DD format."`
	UntilVersion string `json:"until_version,omitempty" jsonschema:"Earliest release version that may remove the old form."`
}

// CountError is a failed item in the array returned by `new --count --json`.
type CountError struct {
	V     int    `json:"v" jsonschema:"Schema version number (1)."`
	Name  string `json:"name" jsonschema:"Session name that failed to start."`
	Error Error  `json:"error" jsonschema:"Structured error explaining why the session did not start."`
}

// VersionResult is the output of `version --json`.
type VersionResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Helper   string `json:"helper" jsonschema:"Embedded host helper version."`
	Protocol string `json:"protocol" jsonschema:"Bridge wire protocol version."`
	Version  string `json:"version" jsonschema:"Client release version."`
}

// SchemaCatalog is the output of `api schema --json`.
type SchemaCatalog struct {
	V       int             `json:"v" jsonschema:"Schema version number (1)."`
	Schemas []SchemaSummary `json:"schemas" jsonschema:"Registered public output schemas."`
}

// SchemaSummary describes one schema in SchemaCatalog.
type SchemaSummary struct {
	Name     string   `json:"name" jsonschema:"Short schema name accepted by api schema."`
	Title    string   `json:"title" jsonschema:"Human-readable schema title."`
	Version  int      `json:"version" jsonschema:"Current schema version number."`
	Tier     Tier     `json:"tier" jsonschema:"Stability tier (stable or experimental)."`
	TopLevel string   `json:"top_level" jsonschema:"Top-level CLI encoding: object, array, stream, array|object or array|stream."`
	ID       string   `json:"id" jsonschema:"Canonical JSON Schema $id URI."`
	Commands []string `json:"commands" jsonschema:"CLI commands that emit this shape."`
	Summary  string   `json:"summary" jsonschema:"Short description of the shape."`
}

// SchemaBundle is the output of `api schema --all --json`.
type SchemaBundle struct {
	V       int                           `json:"v" jsonschema:"Schema version number (1)."`
	Schemas map[string]*jsonschema.Schema `json:"schemas" jsonschema:"Draft 2020-12 JSON Schemas keyed by schema name."`
}
