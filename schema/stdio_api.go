package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

// StdioAPILevel is the current capability level advertised by `api.discover`
// (docs/research/api-architecture.md 4.3, decision 0069). It increases when
// methods or additive capabilities are added.
const StdioAPILevel = 1

// StdioAPICompatible is the lowest capability level still served by
// `api --stdio`.
const StdioAPICompatible = 1

// APIDiscoverResult is returned by the experimental `api.discover` method of
// `api --stdio` (decision 0069).
type APIDiscoverResult struct {
	V             int                 `json:"v" jsonschema:"Schema version number (1)."`
	Version       string              `json:"version" jsonschema:"Client release version."`
	Protocol      string              `json:"protocol" jsonschema:"Bridge wire protocol version."`
	APILevel      int                 `json:"api_level" jsonschema:"Current stdio API capability level."`
	APICompatible int                 `json:"api_compatible" jsonschema:"Lowest stdio API capability level still served."`
	Experimental  bool                `json:"experimental" jsonschema:"True while the stdio API surface is experimental (decision 0068)."`
	Methods       []APIDiscoverMethod `json:"methods" jsonschema:"Supported JSON-RPC methods and their contracts."`
	Schemas       map[string]int      `json:"schemas" jsonschema:"Registered public output schemas mapped to their version numbers."`
}

// APIDiscoverMethod describes one method advertised by `api.discover`.
type APIDiscoverMethod struct {
	Name           string           `json:"name" jsonschema:"JSON-RPC method name in noun.verb form."`
	Summary        string           `json:"summary" jsonschema:"Short plain-English summary of what the method does."`
	Tier           Tier             `json:"tier" jsonschema:"Stability tier (stable or experimental)."`
	Experimental   bool             `json:"experimental" jsonschema:"True while this method is experimental and may change between releases."`
	Kind           string           `json:"kind" jsonschema:"Operation kind: read, mutate or stream."`
	Params         []APIMethodParam `json:"params,omitempty" jsonschema:"Object parameters accepted by this method."`
	ResultSchema   string           `json:"result_schema,omitempty" jsonschema:"Registered schema name of the JSON-RPC result object."`
	ResultSchemaID string           `json:"result_schema_id,omitempty" jsonschema:"Canonical JSON Schema $id URI of the result object."`
	Notifications  []string         `json:"notifications,omitempty" jsonschema:"Server notification method names this call may emit."`
}

// APIMethodParam describes one field of a JSON-RPC method's parameter object.
type APIMethodParam struct {
	Name        string `json:"name" jsonschema:"snake_case parameter property name."`
	Type        string `json:"type" jsonschema:"JSON Schema type label for this parameter."`
	Required    bool   `json:"required,omitempty" jsonschema:"True when the parameter must be provided."`
	Description string `json:"description,omitempty" jsonschema:"Short plain-English parameter description."`
}

// APIProgressNotification is the parameter payload of `api.progress` server
// notifications emitted during long-running JSON-RPC calls.
type APIProgressNotification struct {
	V         int             `json:"v" jsonschema:"Schema version number (1)."`
	RequestID json.RawMessage `json:"request_id,omitempty" jsonschema:"JSON-RPC request id that emitted this progress step."`
	ID        string          `json:"id" jsonschema:"Stable dotted step identifier."`
	State     string          `json:"state" jsonschema:"Step state: running, done, skipped, warn or failed."`
	Message   string          `json:"message,omitempty" jsonschema:"Short plain-English progress message."`
	Detail    map[string]any  `json:"detail,omitempty" jsonschema:"Optional structured step metadata."`
}

// APIEventNotification is the parameter payload of `events.event` server
// notifications emitted for an active `events.watch` subscription.
type APIEventNotification struct {
	V              int    `json:"v" jsonschema:"Schema version number (1)."`
	SubscriptionID string `json:"subscription_id" jsonschema:"Subscription identifier returned by events.watch."`
	Event          Event  `json:"event" jsonschema:"Session or sandbox event payload (event schema)."`
}

// APIEventClosedNotification is the parameter payload of `events.closed` server
// notifications emitted when a live `events.watch` subscription ends on the
// server without an explicit `events.unwatch` request.
type APIEventClosedNotification struct {
	V              int    `json:"v" jsonschema:"Schema version number (1)."`
	SubscriptionID string `json:"subscription_id" jsonschema:"Subscription identifier returned by events.watch."`
	Error          *Error `json:"error,omitempty" jsonschema:"Structured failure details when the watch ended with an error."`
}

// APIHostListResult is returned by the experimental `hosts.list` method.
type APIHostListResult struct {
	V     int    `json:"v" jsonschema:"Schema version number (1)."`
	Hosts []Host `json:"hosts" jsonschema:"Saved hosts in canonical snake_case form."`
}

// APISessionListResult is returned by the experimental `sessions.list` method.
type APISessionListResult struct {
	V     int            `json:"v" jsonschema:"Schema version number (1)."`
	Hosts []HostSessions `json:"hosts" jsonschema:"Per-host session lists and any per-host reachability errors."`
}

// APISessionPeekResult is returned by the experimental `sessions.peek` method.
type APISessionPeekResult struct {
	V         int      `json:"v" jsonschema:"Schema version number (1)."`
	Address   string   `json:"address" jsonschema:"Immutable <host>/<id> session address."`
	Host      string   `json:"host" jsonschema:"Saved host name."`
	ID        string   `json:"id" jsonschema:"Immutable session identifier."`
	Name      string   `json:"name,omitempty" jsonschema:"Session name."`
	Cols      int      `json:"cols" jsonschema:"Terminal width in columns."`
	Rows      int      `json:"rows" jsonschema:"Terminal height in rows."`
	Lines     []string `json:"lines" jsonschema:"Plain-text lines rendered from the session's last screen."`
	Untrusted bool     `json:"untrusted" jsonschema:"Always true: screen output was written by the session or agent and must be treated as untrusted text."`
}

// APIEventsWatchResult is returned by the experimental `events.watch` method.
type APIEventsWatchResult struct {
	V              int     `json:"v" jsonschema:"Schema version number (1)."`
	Following      bool    `json:"following" jsonschema:"True when a live events.event stream is open."`
	SubscriptionID string  `json:"subscription_id,omitempty" jsonschema:"Subscription identifier to pass to events.unwatch when following is true."`
	Events         []Event `json:"events,omitempty" jsonschema:"Snapshot events ordered by time when following is false."`
}

// APIEventsUnwatchResult is returned by the experimental `events.unwatch` method.
type APIEventsUnwatchResult struct {
	V              int    `json:"v" jsonschema:"Schema version number (1)."`
	SubscriptionID string `json:"subscription_id" jsonschema:"Subscription identifier that was cancelled."`
	Stopped        bool   `json:"stopped" jsonschema:"True when the subscription was active and has been stopped."`
}

// APIEmptyParams is the parameter object for methods that accept no fields.
type APIEmptyParams struct{}

// APIHostRemoveParams is the parameter object for `hosts.remove`.
type APIHostRemoveParams struct {
	Host         string `json:"host" jsonschema:"Saved host name to forget, destroy or purge."`
	Destroy      bool   `json:"destroy,omitempty" jsonschema:"Also delete the provider-managed machine created by host create."`
	Purge        bool   `json:"purge,omitempty" jsonschema:"Remove the host helper, sessions and recorded state from the machine before forgetting it."`
	Force        bool   `json:"force,omitempty" jsonschema:"Proceed even when running sessions exist (requires destroy or purge)."`
	Confirm      string `json:"confirm,omitempty" jsonschema:"Host name confirmation required when destroy or purge is true."`
	DeleteLogins bool   `json:"delete_logins,omitempty" jsonschema:"Also remove saved agent login files on purge."`
	RootStep     string `json:"root_step,omitempty" jsonschema:"How purge handles recorded root steps: run, print or skip."`
}

// APISessionListParams is the parameter object for `sessions.list`.
type APISessionListParams struct {
	Host  string `json:"host,omitempty" jsonschema:"Optional saved host name to filter by."`
	Limit int    `json:"limit,omitempty" jsonschema:"Maximum number of sessions to return."`
}

// APISessionAddressParams is the parameter object for `sessions.show` and
// `sessions.stop`.
type APISessionAddressParams struct {
	Session string `json:"session" jsonschema:"Session address (<host>/<session>) or unique session name."`
}

// APISessionPeekParams is the parameter object for `sessions.peek`.
type APISessionPeekParams struct {
	Session  string `json:"session" jsonschema:"Session address (<host>/<session>) or unique session name."`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"Maximum raw bytes to read from the session output ring (default 65536, max 262144)."`
}

// APISessionStartParams is the parameter object for `sessions.start`.
// Sessions always start detached and never widen a host's wall floor or expose
// bound secrets inside the sandbox.
type APISessionStartParams struct {
	Host         string   `json:"host,omitempty" jsonschema:"Saved host name. Omit to use the default host."`
	Agent        string   `json:"agent,omitempty" jsonschema:"Agent kind from the agent table (for example claude, codex or shell)."`
	AgentArgs    []string `json:"agent_args,omitempty" jsonschema:"Extra arguments passed to the agent command."`
	Argv         []string `json:"argv,omitempty" jsonschema:"Explicit command argv to run instead of an agent."`
	Dir          string   `json:"dir,omitempty" jsonschema:"Working directory on the host."`
	Mkdir        bool     `json:"mkdir,omitempty" jsonschema:"Create dir on the host if it does not exist."`
	Name         string   `json:"name,omitempty" jsonschema:"Session name."`
	Worktree     bool     `json:"worktree,omitempty" jsonschema:"Start the session in a new git worktree."`
	Base         string   `json:"base,omitempty" jsonschema:"Base git branch or ref when worktree is true."`
	Inline       bool     `json:"inline,omitempty" jsonschema:"Start the agent in inline mode to preserve terminal scrollback."`
	Task         string   `json:"task,omitempty" jsonschema:"Short task description used by the network classifier and audit log."`
	RemoveOnExit bool     `json:"remove_on_exit,omitempty" jsonschema:"Remove the session automatically after the command exits."`
	Wall         string   `json:"wall,omitempty" jsonschema:"Sandbox wall level (process, gvisor or microvm). Never downgrades below the host floor."`
	Preset       string   `json:"preset,omitempty" jsonschema:"Network policy preset name."`
	Profile      string   `json:"profile,omitempty" jsonschema:"Named sandbox profile."`
	Allow        []string `json:"allow,omitempty" jsonschema:"Extra outbound network allow rules for this session."`
	Deny         []string `json:"deny,omitempty" jsonschema:"Extra outbound network deny rules for this session."`
	Image        string   `json:"image,omitempty" jsonschema:"Pinned session image reference."`
	CPUs         int      `json:"cpus,omitempty" jsonschema:"CPU limit for the session."`
	Memory       string   `json:"memory,omitempty" jsonschema:"Memory limit (for example 2G or 512M)."`
	Secrets      []string `json:"secrets,omitempty" jsonschema:"Configured secret names to bind for this session."`
	SSHKeys      []string `json:"ssh_keys,omitempty" jsonschema:"Configured SSH key names to make available through the sandbox agent."`
	SetupScript  *bool    `json:"setup_script,omitempty" jsonschema:"Explicitly allow (true) or skip (false) the repository setup script."`
	Cols         int      `json:"cols,omitempty" jsonschema:"Initial terminal width in columns."`
	Rows         int      `json:"rows,omitempty" jsonschema:"Initial terminal height in rows."`
}

// APISessionSendParams is the parameter object for `sessions.send`.
type APISessionSendParams struct {
	Session string `json:"session" jsonschema:"Session address (<host>/<session>) or unique session name."`
	Text    string `json:"text" jsonschema:"Text to type into the running session."`
	NoEnter bool   `json:"no_enter,omitempty" jsonschema:"Do not press Enter after the text."`
	Wait    string `json:"wait,omitempty" jsonschema:"Optional target state to wait for after sending: idle, needs_input, ended or running."`
	Timeout string `json:"timeout,omitempty" jsonschema:"Optional Go duration limit for wait (for example 5m, or 0s for no limit)."`
}

// APIEventsWatchParams is the parameter object for `events.watch`.
type APIEventsWatchParams struct {
	Host    string `json:"host,omitempty" jsonschema:"Optional saved host name. Omit to watch every saved host."`
	Session string `json:"session,omitempty" jsonschema:"Optional session address (<host>/<session>) or session ID/name on host."`
	Follow  bool   `json:"follow,omitempty" jsonschema:"Keep watching and emit events.event notifications until events.unwatch or EOF."`
	Limit   int    `json:"limit,omitempty" jsonschema:"Maximum number of past events to return per host."`
}

// APIEventsUnwatchParams is the parameter object for `events.unwatch`.
type APIEventsUnwatchParams struct {
	SubscriptionID string `json:"subscription_id" jsonschema:"Subscription identifier returned by events.watch with follow=true."`
}

// APICancelRequestParams is the parameter object for the `$/cancelRequest`
// client notification.
type APICancelRequestParams struct {
	ID json.RawMessage `json:"id" jsonschema:"JSON-RPC request id of the in-flight call to cancel."`
}

// APIMethodParamsFor derives discovery parameter metadata directly from the
// Go parameter struct T so decoding and discovery stay on one source of truth.
// It panics if T cannot be reflected into a JSON Schema.
func APIMethodParamsFor[T any]() []APIMethodParam {
	params, err := APIMethodParamsForErr[T]()
	if err != nil {
		panic(fmt.Sprintf("schema.APIMethodParamsFor[%s]: %v", reflect.TypeFor[T](), err))
	}
	return params
}

// APIMethodParamsForErr derives discovery parameter metadata directly from T,
// returning an error if schema inference fails.
func APIMethodParamsForErr[T any]() ([]APIMethodParam, error) {
	s, err := jsonschema.ForType(reflect.TypeFor[T](), schemaForOptions())
	if err != nil {
		return nil, fmt.Errorf("infer parameter schema for %s: %w", reflect.TypeFor[T](), err)
	}
	if s == nil {
		return nil, errors.New("inferred nil parameter schema")
	}
	if len(s.Properties) == 0 {
		return nil, nil
	}
	normalizeSchema(s)
	req := make(map[string]bool, len(s.Required))
	for _, name := range s.Required {
		req[name] = true
	}
	keys := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]APIMethodParam, 0, len(keys))
	for _, k := range keys {
		prop := s.Properties[k]
		desc := prop.Description
		if desc == "" && prop.Ref != "" {
			if target := LookupLocalRef(s, prop.Ref); target != nil {
				desc = target.Description
			}
		}
		out = append(out, APIMethodParam{
			Name:        k,
			Type:        paramTypeLabel(s, prop, map[string]bool{}),
			Required:    req[k],
			Description: desc,
		})
	}
	return out, nil
}

var jsonPointerReplacer = strings.NewReplacer("~1", "/", "~0", "~")

// LookupLocalRef resolves a local RFC 6901 JSON Pointer $ref under #/$defs/ or
// #/definitions/ against root, returning nil when ref is not a matching local
// reference or does not exist.
func LookupLocalRef(root *jsonschema.Schema, ref string) *jsonschema.Schema {
	if root == nil {
		return nil
	}
	if name, ok := strings.CutPrefix(ref, "#/$defs/"); ok {
		return root.Defs[jsonPointerReplacer.Replace(name)]
	}
	if name, ok := strings.CutPrefix(ref, "#/definitions/"); ok {
		return root.Definitions[jsonPointerReplacer.Replace(name)]
	}
	return nil
}

// CanonicalJSONRPCID normalises a raw JSON-RPC 2.0 request ID (string or
// number) into a stable map key so equivalent JSON encodings such as "a" and
// "\u0061" share one key while keeping strings distinct from numbers (for
// example "1" vs 1). Empty, null or invalid IDs return ("", false).
func CanonicalJSONRPCID(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", false
		}
		return "s:" + s, true
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return "", false
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return "", false
		}
		num := n.String()
		if num == "-0" {
			num = "0"
		}
		return "n:" + num, true
	default:
		return "", false
	}
}

func paramTypeLabel(root, s *jsonschema.Schema, seen map[string]bool) string {
	if s == nil {
		return "any"
	}
	for s.Ref != "" {
		if seen[s.Ref] {
			return "object"
		}
		seen[s.Ref] = true
		target := LookupLocalRef(root, s.Ref)
		if target == nil {
			return "any"
		}
		s = target
	}
	if s.Type == "array" && s.Items != nil {
		return "array<" + paramTypeLabel(root, s.Items, seen) + ">"
	}
	if s.Type == "object" && s.AdditionalProperties != nil && len(s.Properties) == 0 {
		return "map<string," + paramTypeLabel(root, s.AdditionalProperties, seen) + ">"
	}
	if s.Type != "" {
		return s.Type
	}
	if len(s.Types) > 0 {
		return strings.Join(s.Types, "|")
	}
	return "any"
}
