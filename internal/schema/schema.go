// Package schema defines the public machine-readable output types, their
// stability tiers, and Draft 2020-12 JSON Schema generation.
//
// It imports only the standard library, github.com/google/jsonschema-go and
// internal/brand so that adapters and future SDKs share one contract without
// depending on internal wire or CLI packages.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/brand"
)

// Version is the current schema version written as "v" on every top-level
// JSON object and every element of a top-level JSON array.
const Version = 1

// Draft202012 is the JSON Schema meta-schema URI emitted in "$schema".
const Draft202012 = "https://json-schema.org/draft/2020-12/schema"

// Tier classifies a public surface's compatibility promise (decision 0068).
type Tier string

const (
	// TierStable promises additive-only evolution within a schema version, with
	// a two-release or 12-month deprecation window for breaking changes.
	TierStable Tier = "stable"
	// TierExperimental marks surfaces that may change before promotion.
	TierExperimental Tier = "experimental"
)

// Top-level CLI shapes describing how commands print a schema.
const (
	ShapeObject        = "object"
	ShapeArray         = "array"
	ShapeStream        = "stream"
	ShapeArrayOrObject = "array|object"
	ShapeArrayOrStream = "array|stream"
)

// Entry describes one registered output schema in the public catalog.
type Entry struct {
	Name     string
	Title    string
	Version  int
	Tier     Tier
	TopLevel string
	Commands []string
	Summary  string
	goType   reflect.Type
}

// ID returns the canonical "$id" URI for e.
func (e Entry) ID() string {
	return SchemaID(e.Name, e.Version)
}

// SchemaID returns the canonical "$id" URI for a named schema version.
func SchemaID(name string, version int) string {
	return fmt.Sprintf("https://%s.dev/schemas/v%d/%s.schema.json", brand.Name, version, name)
}

var entries = []Entry{
	entryFor[ErrorLine]("error", "Error line", ShapeObject,
		[]string{"any failing command --json (stderr)"},
		"One JSON error line printed on stderr when a command fails with --json."),
	entryFor[WarningLine]("warning", "Warning line", ShapeObject,
		[]string{"any command --json (stderr)"},
		"One JSON warning or deprecation note line printed on stderr with --json."),
	entryFor[Session]("session", "Session", ShapeObject,
		[]string{"show", "new --detach", "resume --detach", "stop", "shell --detach", "wait", "send", "agents login"},
		"One session object with its host, immutable host/id address and active fields."),
	entryFor[HostSessions]("host_sessions", "Host session list", ShapeArray,
		[]string{"ls"},
		"One host's session list entry in the array returned by ls --json."),
	entryFor[CountError]("count_error", "Batch start error", ShapeArray,
		[]string{"new --count"},
		"One failed session item in the array returned by new --count --json."),
	entryFor[PlaceDryRun]("place_dry_run", "Placement dry-run", ShapeObject,
		[]string{"new auto --dry-run"},
		"Ranked and rejected pool hosts evaluated by new auto --dry-run --json."),
	entryFor[ForkResult]("fork", "Fork result", ShapeObject,
		[]string{"fork --detach", "fork --count"},
		"Started child sessions and per-child failures returned by fork --json."),
	entryFor[RewindList]("rewind_list", "Checkpoint list", ShapeObject,
		[]string{"rewind --list"},
		"Stored microvm disk checkpoints and current branch heads returned by rewind --list --json."),
	entryFor[RewindResult]("rewind", "Rewind result", ShapeObject,
		[]string{"rewind"},
		"Selected checkpoint name and restarted session returned by rewind --json."),
	entryFor[PruneHostResult]("prune_host", "Prune host result", ShapeArray,
		[]string{"prune"},
		"One host's pruned or kept stopped sessions in the array returned by prune --json."),
	entryFor[Event]("event", "Session event", ShapeArrayOrStream,
		[]string{"events", "events --follow"},
		"One session or sandbox event returned in an array or JSON Lines stream."),
	entryFor[SessionLogEntry]("session_log", "Session log entry", ShapeArrayOrStream,
		[]string{"logs", "logs --follow"},
		"One redacted host-side log entry from a session's holder, supervisor or setup log."),
	entryFor[PortsResult]("ports", "Session ports", ShapeObject,
		[]string{"ports"},
		"TCP ports a session's processes listen on."),
	entryFor[PullResult]("pull", "Pull result", ShapeObject,
		[]string{"pull"},
		"Git branch, working-tree apply and conversation changes pulled from a session."),
	entryFor[CopyResult]("cp", "Copy result", ShapeObject,
		[]string{"cp"},
		"Files and byte count transferred between this machine and a session over SFTP."),
	entryFor[RemoveResult]("rm", "Session removal result", ShapeObject,
		[]string{"rm"},
		"Deleted session details, removed child sessions and any kept-worktree note."),
	entryFor[RenameResult]("rename", "Session rename result", ShapeObject,
		[]string{"rename"},
		"Updated session address, previous name and new name returned by rename --json."),
	entryFor[SSHConfigResult]("ssh_config", "SSH config result", ShapeObject,
		[]string{"ssh-config"},
		"Managed SSH config paths and ~/.ssh/config Include status written or removed."),
	entryFor[PolicySnapshot]("policy_snapshot", "Policy snapshot", ShapeObject,
		[]string{"policy ls", "policy rm --in", "policy refuse"},
		"Merged sandbox policy, rules, layers and held network requests."),
	entryFor[PolicyRuleResult]("policy_rule", "Policy rule change", ShapeObject,
		[]string{"policy allow", "policy deny"},
		"Result of adding or previewing a policy allow or deny rule."),
	entryFor[PolicyRemoveResult]("policy_remove", "Policy rule removal", ShapeObject,
		[]string{"policy rm"},
		"Result of removing or previewing removal of a policy rule from config or host layers."),
	entryFor[PolicyDecision]("policy_decision", "Policy check decision", ShapeObject,
		[]string{"policy check"},
		"Deciding rule, layer and action for a target evaluated against merged policy."),
	entryFor[PolicyLogEntry]("policy_log", "Policy audit log entry", ShapeArrayOrStream,
		[]string{"policy log", "policy log --follow"},
		"One trusted audit log entry from a walled session."),
	entryFor[PolicyApplyResult]("policy_apply", "Policy apply result", ShapeObject,
		[]string{"policy apply"},
		"Preview or live push of changed policy files to running sandboxes."),
	entryFor[PolicyLockdownResult]("policy_lockdown", "Policy lockdown result", ShapeObject,
		[]string{"policy lockdown"},
		"Result of enabling or lifting host-wide sandbox lockdown."),
	entryFor[PolicyLearnResult]("policy_learn", "Policy learn result", ShapeObject,
		[]string{"policy learn"},
		"Proposed and written allow rules learned from a session's audit log."),
	entryFor[ImageRecord]("image", "Session image", ShapeArrayOrObject,
		[]string{"image ls", "image pull", "image rm"},
		"One converted OCI or saved session image record stored on a host."),
	entryFor[ImageSaveResult]("image_save", "Saved session image", ShapeObject,
		[]string{"image save"},
		"Saved microvm session image digest, root hash, flagged changes and omitted paths returned by image save --json."),
	entryFor[DoctorResult]("doctor", "Local doctor report", ShapeObject,
		[]string{"doctor"},
		"Checks and available or applied fixes on this computer."),
	entryFor[DoctorTerminalResult]("doctor_terminal", "Terminal capability probe", ShapeObject,
		[]string{"doctor terminal"},
		"Probed terminal capabilities, XTVERSION identity and advisory matches."),
	entryFor[DoctorKeyEvent]("doctor_key", "Terminal key event", ShapeStream,
		[]string{"doctor keys"},
		"One compact JSON object line per key or paste event streamed by doctor keys --json."),
	entryFor[DebugStartResult]("debug_start", "Debug start result", ShapeObject,
		[]string{"debug start"},
		"Enabled host debug categories, expiry timestamp and record file for a session."),
	entryFor[DebugStopResult]("debug_stop", "Debug stop result", ShapeObject,
		[]string{"debug stop"},
		"Result of turning off session debugging on a host."),
	entryFor[DebugSaveResult]("debug_save", "Debug save result", ShapeObject,
		[]string{"debug save"},
		"Saved execution trace file path and size on the host."),
	entryFor[DebugProfileResult]("debug_profile", "Debug profile result", ShapeObject,
		[]string{"debug profile"},
		"Written CPU, heap or goroutine profile path and size on the host."),
	entryFor[DebugBundleResult]("debug_bundle", "Debug bundle result", ShapeObject,
		[]string{"debug bundle"},
		"Written local debug archive path, contents, replacement counts and notes."),
	entryFor[Host]("host", "Saved host", ShapeArray,
		[]string{"host ls"},
		"Canonical snake_case representation of one saved host from hosts.toml."),
	entryFor[HostAddResult]("host_add", "Host add result", ShapeObject,
		[]string{"host add"},
		"Saved host details, helper install outcome, setup checks and sandbox prepare status from host add."),
	entryFor[HostCreateResult]("host_create", "Host create result", ShapeObject,
		[]string{"host create"},
		"Created provider machine details, helper install outcome, setup checks and sandbox prepare status from host create."),
	entryFor[HostRekeyResult]("host_rekey", "Host rekey result", ShapeObject,
		[]string{"host rekey"},
		"Old and new SSH host key fingerprints and trust state after replacing a pinned host key."),
	entryFor[HostRmResult]("host_rm", "Host removal result", ShapeObject,
		[]string{"host rm"},
		"Outcome of forgetting a host, destroying its created machine or purging everything placed on it."),
	entryFor[HostSetResult]("host_set", "Host settings update", ShapeObject,
		[]string{"host set"},
		"Applied per-host setting changes and resulting host settings."),
	entryFor[HostShow]("host_show", "Host details", ShapeObject,
		[]string{"host show"},
		"Saved host settings combined with live reachability, system info and sandbox probe."),
	entryFor[HostDefaultResult]("host_default", "Default host", ShapeObject,
		[]string{"host default"},
		"Effective default host name and where it came from."),
	entryFor[HostTestResult]("host_test", "Host connection test", ShapeObject,
		[]string{"host test"},
		"Connect and round-trip latency measurements for one host."),
	entryFor[HostUpgradeResult]("host_upgrade", "Host upgrade result", ShapeObject,
		[]string{"host upgrade"},
		"Helper, runtime artefact and malicious-package feed installation status for one host."),
	entryFor[HostDoctorResult]("host_doctor", "Host doctor report", ShapeObject,
		[]string{"host doctor"},
		"System info, checks, sandbox probe, agent checks and optional fixes for one host."),
	entryFor[HostRestoreResult]("host_restore", "Host restore result", ShapeObject,
		[]string{"host restore"},
		"Per-session outcomes when restoring sessions stopped by a host restart."),
	entryFor[HostStartResult]("host_start", "Host start result", ShapeObject,
		[]string{"host start"},
		"Outcome of starting a host through its provider or provider script."),
	entryFor[HostStopResult]("host_stop", "Host stop result", ShapeObject,
		[]string{"host stop"},
		"Outcome of stopping a host through its provider or provider script."),
	entryFor[HostStatusResult]("host_status", "Host provider status", ShapeObject,
		[]string{"host status"},
		"Machine or provider-script status for one host."),
	entryFor[HostAlertsResult]("host_alerts", "Host alerts status", ShapeObject,
		[]string{"host alerts"},
		"Host alerts configuration and recent delivery log entries."),
	entryFor[HostAlertsSetResult]("host_alerts_set", "Host alerts update", ShapeObject,
		[]string{"host alerts set"},
		"Updated host alerts configuration and file status after host alerts set."),
	entryFor[HostAlertsOffResult]("host_alerts_off", "Host alerts off result", ShapeObject,
		[]string{"host alerts off"},
		"Result of removing a host's alerts file."),
	entryFor[HostAlertsTestResult]("host_alerts_test", "Host alerts test result", ShapeObject,
		[]string{"host alerts test"},
		"Per-destination delivery outcomes from sending a test alert."),
	entryFor[AlertLogItem]("alert_log", "Alert delivery log entry", ShapeArray,
		[]string{"host alerts log"},
		"One delivery attempt or skip entry from a host's alerts log."),
	entryFor[Agent]("agent", "Agent table entry", ShapeArray,
		[]string{"agents ls"},
		"One built-in agent definition from the agent table."),
	entryFor[AgentInstallResult]("agent_install", "Agent install result", ShapeObject,
		[]string{"agents install"},
		"Existing agent check or started detached installer session returned by agents install --json."),
	entryFor[KeymapEntry]("keymap", "Launcher keymap entry", ShapeArray,
		[]string{"config keymap"},
		"One launcher command and its effective key bindings."),
	entryFor[ConfigPathResult]("config_path", "Config file paths", ShapeObject,
		[]string{"config path"},
		"Configuration directory and paths to config.toml and hosts.toml."),
	entryFor[ConfigCheckResult]("config_check", "Config check report", ShapeObject,
		[]string{"config check"},
		"Validation report for config.toml and hosts.toml with per-finding locations."),
	entryFor[VersionResult]("version", "Version info", ShapeObject,
		[]string{"version"},
		"Client version, bridge protocol version and embedded helper version."),
	entryFor[UpgradeResult]("upgrade", "Upgrade result", ShapeObject,
		[]string{"upgrade"},
		"Client release upgrade outcome and saved-host helper status returned by upgrade --json."),
	entryFor[SchemaCatalog]("schema_list", "Schema catalogue", ShapeObject,
		[]string{"api schema"},
		"Index of all registered machine-readable output and exec-contract schemas."),
	entryFor[ProviderJob]("provider_job", "Provider script job", ShapeObject,
		[]string{"provider script (stdin)"},
		"JSON job written to a host provider script's stdin for start, stop or status."),
	entryFor[AlertEvent]("alert_event", "Alert event", ShapeObject,
		[]string{"alert command (stdin)", "alert webhook (json)"},
		"JSON event sent to an alert command on stdin or a JSON webhook by HTTP POST."),
}

func entryFor[T any](name, title, topLevel string, commands []string, summary string) Entry {
	return Entry{
		Name:     name,
		Title:    title,
		Version:  Version,
		Tier:     TierStable,
		TopLevel: topLevel,
		Commands: commands,
		Summary:  summary,
		goType:   reflect.TypeFor[T](),
	}
}

// Registry returns every registered schema entry in deterministic order.
func Registry() []Entry {
	out := make([]Entry, len(entries))
	for i, e := range entries {
		e.Commands = slices.Clone(e.Commands)
		out[i] = e
	}
	return out
}

// Names returns every registered schema name in registry order.
func Names() []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name
	}
	return out
}

// Lookup finds a registered schema by name.
func Lookup(name string) (Entry, bool) {
	for _, e := range entries {
		if e.Name == name {
			e.Commands = slices.Clone(e.Commands)
			return e, true
		}
	}
	return Entry{}, false
}

// Catalog builds the structured schema catalog returned by `api schema --json`.
func Catalog() SchemaCatalog {
	list := make([]SchemaSummary, len(entries))
	for i, e := range entries {
		list[i] = SchemaSummary{
			Name:     e.Name,
			Title:    e.Title,
			Version:  e.Version,
			Tier:     e.Tier,
			TopLevel: e.TopLevel,
			ID:       e.ID(),
			Commands: slices.Clone(e.Commands),
			Summary:  e.Summary,
		}
	}
	return SchemaCatalog{V: Version, Schemas: list}
}

// Generate builds the Draft 2020-12 JSON Schema for the named registry entry.
func Generate(name string) (*jsonschema.Schema, error) {
	e, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("unknown schema %q", name)
	}
	return generateEntry(e)
}

// GenerateAll builds Draft 2020-12 JSON Schemas for every registered entry.
func GenerateAll() (map[string]*jsonschema.Schema, error) {
	out := make(map[string]*jsonschema.Schema, len(entries))
	for _, e := range entries {
		s, err := generateEntry(e)
		if err != nil {
			return nil, fmt.Errorf("generate schema %q: %w", e.Name, err)
		}
		out[e.Name] = s
	}
	return out, nil
}

// Marshal encodes s as indented JSON with a trailing newline.
func Marshal(s *jsonschema.Schema) ([]byte, error) {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode JSON schema: %w", err)
	}
	return append(raw, '\n'), nil
}

// Validate validates a single JSON object document against the named schema.
func Validate(name string, raw []byte) error {
	rs, err := resolveSchema(name)
	if err != nil {
		return err
	}
	var val any
	if err := json.Unmarshal(raw, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

// ValidateCLIOutput validates a CLI --json payload against the named schema.
// When raw is a JSON array, each element is validated against the object schema.
func ValidateCLIOutput(name string, raw []byte) error {
	rs, err := resolveSchema(name)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	var val any
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return fmt.Errorf("decode JSON for schema %q: %w", name, err)
	}
	if arr, ok := val.([]any); ok {
		for i, item := range arr {
			if err := rs.Validate(item); err != nil {
				return fmt.Errorf("validate item %d against schema %q: %w", i, name, err)
			}
		}
		return nil
	}
	if err := rs.Validate(val); err != nil {
		return fmt.Errorf("validate against schema %q: %w", name, err)
	}
	return nil
}

func resolveSchema(name string) (*jsonschema.Resolved, error) {
	s, err := Generate(name)
	if err != nil {
		return nil, err
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve schema %q: %w", name, err)
	}
	return rs, nil
}

func generateEntry(e Entry) (*jsonschema.Schema, error) {
	opts := &jsonschema.ForOptions{
		TypeSchemas: map[reflect.Type]*jsonschema.Schema{
			reflect.TypeFor[time.Time]():       {Type: "string", Format: "date-time"},
			reflect.TypeFor[json.RawMessage](): {},
		},
	}
	s, err := jsonschema.ForType(e.goType, opts)
	if err != nil {
		return nil, fmt.Errorf("infer schema %q: %w", e.Name, err)
	}
	if s == nil {
		return nil, errors.New("inferred nil schema")
	}
	normalizeSchema(s)
	s.Schema = Draft202012
	s.ID = e.ID()
	s.Title = e.Title
	s.Description = e.Summary
	if vProp, ok := s.Properties["v"]; ok {
		v := any(e.Version)
		vProp.Const = &v
	}
	return s, nil
}

// normalizeSchema aligns inferred schemas with the project's JSON contract:
// clients omit unset values instead of writing null (cli-spec 7.2 rule 6), and
// callers must ignore unknown keys added in later releases (rule 9).
func normalizeSchema(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	stripNullType(s)
	if len(s.Properties) > 0 && isFalseSchema(s.AdditionalProperties) {
		s.AdditionalProperties = nil
	}
	normalizeSchema(s.Items)
	normalizeSchema(s.AdditionalProperties)
	for _, prop := range s.Properties {
		normalizeSchema(prop)
	}
	for _, def := range s.Defs {
		normalizeSchema(def)
	}
}

func stripNullType(s *jsonschema.Schema) {
	if len(s.Types) == 0 {
		return
	}
	nonNull := make([]string, 0, len(s.Types))
	for _, t := range s.Types {
		if t != "null" {
			nonNull = append(nonNull, t)
		}
	}
	switch len(nonNull) {
	case 0:
		return
	case 1:
		s.Type = nonNull[0]
		s.Types = nil
	default:
		s.Types = nonNull
	}
}

func isFalseSchema(s *jsonschema.Schema) bool {
	return s != nil && s.Not != nil && s.Type == "" && len(s.Types) == 0 && len(s.Properties) == 0
}
