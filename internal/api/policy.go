package api

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Network policy and hold defaults (isolation spec 7.2 and 8.3).
const (
	FeaturePolicy        = "policy"
	FeaturePolicyCheck   = "policy.check"
	FeaturePolicyLog     = "policy.log"
	FeaturePolicyReplace = "policy.replace"

	DefaultSandboxPreset  = "open"
	DefaultNetworkLAN     = true
	DefaultNetworkUnknown = "deny"
	DefaultNetworkHold    = "20s"
	DefaultNetworkAskOpen = "5m"
	DefaultNetworkHoldDur = 20 * time.Second
	DefaultAskOpenDur     = 5 * time.Minute
	MaxTransparentHoldDur = 3 * time.Second
	MaxNetworkHoldDur     = 5 * time.Minute
	MaxNetworkAskOpenDur  = 24 * time.Hour
	MaxOpenHeldRequests   = 128
	HoldRefusalLimit      = 5
	HoldRefusalWindow     = 10 * time.Minute
	NetworkUnknownHint    = `Set network.unknown = "ask", "deny", "allow" or "classify" in config.toml.`
	NetworkHoldHint       = `Set network.hold = "20s" in config.toml (1s to 5m).`
	NetworkAskOpenHint    = `Set network.ask_open = "5m" in config.toml (1s to 24h).`
	SandboxPresetHint     = `Set sandbox.preset = "locked", "balanced" or "open" in config.toml.`
	NetworkSource         = "network"
	DefaultPolicyDoor     = "net"
	PolicySnapshotVersion = 1
)

// NetworkUnknownMessage formats the validation error message for network.unknown.
func NetworkUnknownMessage(raw string) string {
	return fmt.Sprintf("network.unknown is %q, and it must be ask, deny, allow or classify.", raw)
}

// NetworkHoldMessage formats the validation error message for network.hold.
func NetworkHoldMessage(raw string) string {
	return fmt.Sprintf("network.hold is %q, and it must be a duration from 1s to 5m.", raw)
}

// NetworkAskOpenMessage formats the validation error message for network.ask_open.
func NetworkAskOpenMessage(raw string) string {
	return fmt.Sprintf("network.ask_open is %q, and it must be a duration from 1s to 24h.", raw)
}

// SandboxPresetMessage formats the validation error message for sandbox.preset.
func SandboxPresetMessage(raw string) string {
	return fmt.Sprintf("sandbox.preset is %q, and it must be locked, balanced or open.", raw)
}

// ParseNetworkUnknown validates network.unknown and returns "" when empty so
// callers may apply their layer default.
func ParseNetworkUnknown(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	switch s {
	case "ask", "deny", "allow", "classify":
		return s, nil
	default:
		return "", fmt.Errorf("%s Try: %s", NetworkUnknownMessage(raw), NetworkUnknownHint)
	}
}

// ParseSandboxPreset validates sandbox.preset and returns "" when empty.
func ParseSandboxPreset(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	switch s {
	case "locked", "balanced", "open":
		return s, nil
	default:
		return "", fmt.Errorf("%s Try: %s", SandboxPresetMessage(raw), SandboxPresetHint)
	}
}

// ParseNetworkHold validates network.hold ("1s" to "5m"), applying the built-in
// default ("20s") when raw is empty.
func ParseNetworkHold(raw string) (time.Duration, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultNetworkHoldDur, DefaultNetworkHold, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d > MaxNetworkHoldDur {
		return 0, "", fmt.Errorf("%s Try: %s", NetworkHoldMessage(raw), NetworkHoldHint)
	}
	return d, s, nil
}

// ParseNetworkAskOpen validates network.ask_open ("1s" to "24h"), applying the
// built-in default ("5m") when raw is empty.
func ParseNetworkAskOpen(raw string) (time.Duration, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultAskOpenDur, DefaultNetworkAskOpen, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d > MaxNetworkAskOpenDur {
		return 0, "", fmt.Errorf("%s Try: %s", NetworkAskOpenMessage(raw), NetworkAskOpenHint)
	}
	return d, s, nil
}

// HeldRequest describes one open held network request waiting for the user's
// decision (isolation spec 7.2 and 9.4).
type HeldRequest struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Waiting     int       `json:"waiting"`
	OpenedAt    time.Time `json:"opened_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Registrable string    `json:"registrable,omitempty"`
	UnicodeHost string    `json:"unicode_host,omitempty"`
}

// PolicyRule describes one effective policy rule returned by policy.ls.
type PolicyRule struct {
	ID        string     `json:"id"`
	Action    string     `json:"action"` // "allow" or "deny"
	Door      string     `json:"door"`   // "net" or "push"
	Target    string     `json:"target"`
	Layer     string     `json:"layer"` // "lock", "session", "profile", "repo", "all", "agent", "preset"
	Once      int        `json:"once,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Tools     []string   `json:"tools,omitempty"`
	Removable bool       `json:"removable,omitempty"`
}

// PolicySnapshot is the complete bounded view of one session's network policy
// and currently open held requests returned by policy.ls and policy mutations.
type PolicySnapshot struct {
	Version      int               `json:"v"`
	Revision     uint64            `json:"revision"`
	Session      string            `json:"session,omitempty"`
	Agent        string            `json:"agent,omitempty"`
	Level        string            `json:"level,omitempty"`
	Preset       string            `json:"preset,omitempty"`
	LAN          *bool             `json:"lan,omitempty"`
	Unknown      string            `json:"unknown,omitempty"`
	Profile      string            `json:"profile,omitempty"`
	Repo         string            `json:"repo,omitempty"`
	RepoSections []string          `json:"repo_sections,omitempty"`
	Hold         string            `json:"hold,omitempty"`
	AskOpen      string            `json:"ask_open,omitempty"`
	AskPaused    bool              `json:"ask_paused,omitempty"`
	Refusals     int               `json:"refusals,omitempty"`
	RefusalLimit int               `json:"refusal_limit,omitempty"`
	Held         []HeldRequest     `json:"held,omitempty"`
	Rules        []PolicyRule      `json:"rules,omitempty"`
	Locks        []Rule            `json:"locks,omitempty"`
	ValueSources map[string]string `json:"value_sources,omitempty"`
	LockedKeys   map[string]string `json:"locked_keys,omitempty"`
	Layers       []Layer           `json:"layers,omitempty"`
	Policy       *Policy           `json:"policy,omitempty"`
}

// PolicyListArgs requests a session's merged policy and held requests.
type PolicyListArgs struct {
	ID string `json:"id"`
}

// PolicyCheckArgs asks a session's egress process (or host manifest when
// stopped) which rule and layer decide a target.
type PolicyCheckArgs struct {
	ID     string `json:"id"`
	Door   string `json:"door,omitempty"`
	Target string `json:"target"`
	Agent  string `json:"agent,omitempty"`
}

// PolicyDecision is the result of evaluating a target against a policy.
// Both policy check and the egress process return this shape.
type PolicyDecision struct {
	Action    string `json:"action"` // "allow", "deny", "ask", "classify"
	Door      string `json:"door"`
	Target    string `json:"target"`
	RuleID    string `json:"rule_id,omitempty"`
	Rule      string `json:"rule,omitempty"`
	Layer     string `json:"layer"`
	Reason    string `json:"reason"`
	Note      string `json:"note,omitempty"`
	Locked    bool   `json:"locked,omitempty"`
	IsUnknown bool   `json:"is_unknown,omitempty"`
}

// PolicyAddArgs adds a live allow or deny rule on a running session.
type PolicyAddArgs struct {
	ID         string     `json:"id"`
	Action     string     `json:"action"` // "allow" or "deny"
	Door       string     `json:"door,omitempty"`
	Target     string     `json:"target"`
	Mode       string     `json:"mode,omitempty"`
	Once       bool       `json:"once,omitempty"`
	Count      int        `json:"count,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	HoldID     string     `json:"hold_id,omitempty"`
	Source     string     `json:"source,omitempty"`
	Tools      []string   `json:"tools,omitempty"`
	AllowIDN   bool       `json:"allow_idn,omitempty"`
	PublicPush bool       `json:"public_push,omitempty"`
}

// PolicyRemoveArgs removes a session rule by ID or target string.
type PolicyRemoveArgs struct {
	ID     string `json:"id"`
	Target string `json:"target"`
}

// PolicyRefuseArgs refuses one held network request by its opaque ID.
type PolicyRefuseArgs struct {
	ID     string `json:"id"`
	HoldID string `json:"hold_id"`
}

// HoldAnswerArgs answers one held network request in the launcher or CLI.
// Action is "once", "session" or "deny".
type HoldAnswerArgs struct {
	ID     string `json:"id"`
	HoldID string `json:"hold_id"`
	Action string `json:"action"`
}

// PolicyRuleResult is returned by policy.add.
type PolicyRuleResult struct {
	Rule     PolicyRule     `json:"rule"`
	When     string         `json:"when,omitempty"` // "now" or "next_start"
	Snapshot PolicySnapshot `json:"snapshot"`
}

// PolicyReplaceArgs replaces the config layers (all, host, repo, profile and
// their locks) of a running sandbox while keeping its session, repo_file and
// lockdown layers intact (isolation spec 8.8, 10.4).
type PolicyReplaceArgs struct {
	ID           string   `json:"id"`
	ExpectedHash string   `json:"expected_hash,omitempty"`
	Layers       []Layer  `json:"layers"`
	RepoSections []string `json:"repo_sections,omitempty"`
	Lockdown     *bool    `json:"lockdown,omitempty"`
}

// PolicyReplaceResult is returned by policy.replace after the egress process
// swaps its policy snapshot and closes newly refused flows.
type PolicyReplaceResult struct {
	ID         string         `json:"id"`
	LayersHash string         `json:"layers_hash"`
	NextStart  []string       `json:"next_start,omitempty"`
	Lockdown   bool           `json:"lockdown,omitempty"`
	Snapshot   PolicySnapshot `json:"snapshot"`
}

// PolicyLockdownArgs enables or lifts host-wide lockdown on a host, writing or
// removing StateDir()/lockdown.json and applying the change to every running
// walled sandbox on that host (isolation spec 8.8 step 4).
type PolicyLockdownArgs struct {
	Enable bool `json:"enable"`
}

// PolicyLockdownResult reports the running sandboxes updated by policy.lockdown.
type PolicyLockdownResult struct {
	Enabled bool     `json:"enabled"`
	Updated []string `json:"updated,omitempty"`
	Failed  []string `json:"failed,omitempty"`
}

var policyLogDoors = []string{"net", "model", "push", "pull", "port", "ssh", "exec", "sftp", "secret", "wall"}

// PolicyLogDoors returns a defensive copy of the valid --door filter words for
// policy log (spec 9.1).
func PolicyLogDoors() []string {
	return slices.Clone(policyLogDoors)
}

// PolicyLogEntry is one line from a walled session's trusted audit log
// (isolation spec 9.1). It never carries secret values or terminal output.
type PolicyLogEntry struct {
	V        int    `json:"v,omitempty"`
	Time     string `json:"time"`
	Event    string `json:"event"`
	Door     string `json:"door,omitempty"`
	Session  string `json:"session"`
	Wall     string `json:"wall,omitempty"`
	Driver   string `json:"driver,omitempty"`
	Detail   string `json:"detail,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Signal   string `json:"signal,omitempty"`
	OOM      bool   `json:"oom,omitempty"`
}

// PolicyLogArgs requests audit log entries for one session ("policy.log" or
// "policy.log.watch").
type PolicyLogArgs struct {
	ID     string `json:"id"`
	Door   string `json:"door,omitempty"`
	Since  string `json:"since,omitempty"` // RFC3339 timestamp or Go duration (e.g. "1h")
	Limit  int    `json:"limit,omitempty"`
	Follow bool   `json:"follow,omitempty"`
}

// PolicyLogResult is returned by a non-streaming policy.log request.
type PolicyLogResult struct {
	Session string           `json:"session"`
	Entries []PolicyLogEntry `json:"entries"`
}

// ValidPolicyLogDoor reports whether door is a known policy log door filter.
func ValidPolicyLogDoor(door string) bool {
	return slices.Contains(policyLogDoors, strings.ToLower(strings.TrimSpace(door)))
}

// AuditEventDoor maps a supervisor audit event name to its door category for
// `policy log --door` filtering (isolation spec 9.1).
func AuditEventDoor(event string) string {
	e := strings.ToLower(strings.TrimSpace(event))
	switch {
	case strings.HasPrefix(e, "egress"),
		strings.HasPrefix(e, "policy"),
		strings.HasPrefix(e, "hold"),
		strings.HasPrefix(e, "classifier"),
		strings.HasPrefix(e, "service"),
		strings.HasPrefix(e, "registry"),
		strings.HasPrefix(e, "dns"),
		strings.HasPrefix(e, "net_"),
		strings.HasPrefix(e, "lockdown"):
		return "net"
	case strings.HasPrefix(e, "model"):
		return "model"
	case strings.HasPrefix(e, "push"), strings.HasPrefix(e, "git_push"):
		return "push"
	case strings.HasPrefix(e, "pull"), strings.HasPrefix(e, "copy_out"), strings.HasPrefix(e, "get"):
		return "pull"
	case strings.HasPrefix(e, "port"), strings.HasPrefix(e, "rport"):
		return "port"
	case strings.HasPrefix(e, "ssh"):
		return "ssh"
	case strings.HasPrefix(e, "exec"), strings.HasPrefix(e, "spawn"), e == "kill":
		return "exec"
	case strings.HasPrefix(e, "sftp"), strings.HasPrefix(e, "upload"), strings.HasPrefix(e, "copy_in"), strings.HasPrefix(e, "seed"):
		return "sftp"
	case strings.HasPrefix(e, "secret"), strings.HasPrefix(e, "bound_secret"), e == "decoy":
		return "secret"
	default:
		return "wall"
	}
}

// PolicyRuleFullID returns the full 53-character deterministic spec 8.2 rule
// identifier: "g" followed by the 52 lower-case base32 characters of SHA-256
// over layer kind, layer name, action, door, target and mode. PolicyRuleID
// returns its 7-character prefix, and collision disambiguation extends from
// this full ID.
func PolicyRuleFullID(layerKind, layerName, action, door, target, mode string) string {
	sum := sha256.Sum256([]byte(
		layerKind + "\n" + layerName + "\n" + action + "\n" + door + "\n" + target + "\n" + mode,
	))
	return "g" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

// PolicyRuleID returns the deterministic spec 8.2 rule identifier: "g" followed
// by the first 6 lower-case base32 characters of SHA-256 over layer kind, layer
// name, action, door, target and mode.
func PolicyRuleID(layerKind, layerName, action, door, target, mode string) string {
	return PolicyRuleFullID(layerKind, layerName, action, door, target, mode)[:7]
}

// PolicyRuleIDMatches reports whether query matches a rule's full deterministic
// ID, either as its standard 7-character short ID or as any collision-extended
// prefix (length 7..53) produced by disambiguation.
func PolicyRuleIDMatches(fullID, query string) bool {
	if len(query) < 7 || len(query) > len(fullID) || query[0] != 'g' {
		return false
	}
	return strings.HasPrefix(fullID, query)
}

// PolicyRuleLifetimeIssue describes an invalid combination of policy rule
// lifetime flags (--once / --for) with door, action or model tool grants.
type PolicyRuleLifetimeIssue struct {
	Message string
	Hint    string
}

// ValidatePolicyRuleLifetime checks whether once and hasExpiry (such as
// PolicyAddArgs.Once and PolicyAddArgs.ExpiresAt != nil) are permitted for the
// given policy action, door and tool-grant presence. Both CLI flag checks and
// host/supervisor policy handlers share this validation.
func ValidatePolicyRuleLifetime(action, door string, hasTools, once, hasExpiry bool) *PolicyRuleLifetimeIssue {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "" {
		act = "allow"
	}
	d := strings.ToLower(strings.TrimSpace(door))
	if d == "" {
		d = DefaultPolicyDoor
	}
	if once && hasExpiry {
		return &PolicyRuleLifetimeIssue{
			Message: "--once and --for cannot go together",
			Hint:    "Pass either --once for one flow or --for <duration> for a timed grant.",
		}
	}
	if once && (d != DefaultPolicyDoor || act != "allow" || hasTools) {
		return &PolicyRuleLifetimeIssue{
			Message: "--once applies only to plain net allow rules",
			Hint:    "Leave out --once; only plain net allow rules (without --tools) take --once.",
		}
	}
	if hasExpiry && (d != DefaultPolicyDoor || act != "allow" || hasTools) {
		return &PolicyRuleLifetimeIssue{
			Message: "--for applies only to plain net allow rules",
			Hint:    "Leave out --for; only plain net allow rules (without --tools) take --for.",
		}
	}
	return nil
}
