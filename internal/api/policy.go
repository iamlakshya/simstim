package api

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
	"time"
)

// Network policy and hold defaults (isolation spec 7.2 and 8.3).
const (
	FeaturePolicy = "policy"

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
	NetworkUnknownHint    = `Set network.unknown = "ask", "deny" or "allow" in config.toml`
	NetworkHoldHint       = `Set network.hold = "20s" in config.toml (1s to 5m)`
	NetworkAskOpenHint    = `Set network.ask_open = "5m" in config.toml (1s to 24h)`
	SandboxPresetHint     = `Set sandbox.preset = "locked", "balanced" or "open" in config.toml`
	NetworkSource         = "network"
	DefaultPolicyDoor     = "net"
	PolicySnapshotVersion = 1
)

// NetworkUnknownMessage formats the validation error message for network.unknown.
func NetworkUnknownMessage(raw string) string {
	return fmt.Sprintf("network.unknown is %q, and it must be ask, deny or allow.", raw)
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
	case "ask", "deny", "allow":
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
	ID        string   `json:"id"`
	Action    string   `json:"action"` // "allow" or "deny"
	Door      string   `json:"door"`   // "net" or "push"
	Target    string   `json:"target"`
	Layer     string   `json:"layer"` // "lock", "session", "profile", "repo", "all", "agent", "preset"
	Once      int      `json:"once,omitempty"`
	Tools     []string `json:"tools,omitempty"`
	Removable bool     `json:"removable,omitempty"`
}

// PolicySnapshot is the complete bounded view of one session's network policy
// and currently open held requests returned by policy.ls and policy mutations.
type PolicySnapshot struct {
	Version      int           `json:"v"`
	Revision     uint64        `json:"revision"`
	Session      string        `json:"session,omitempty"`
	Level        string        `json:"level,omitempty"`
	Preset       string        `json:"preset,omitempty"`
	Unknown      string        `json:"unknown,omitempty"`
	Profile      string        `json:"profile,omitempty"`
	Repo         string        `json:"repo,omitempty"`
	Hold         string        `json:"hold,omitempty"`
	AskOpen      string        `json:"ask_open,omitempty"`
	AskPaused    bool          `json:"ask_paused,omitempty"`
	Refusals     int           `json:"refusals,omitempty"`
	RefusalLimit int           `json:"refusal_limit,omitempty"`
	Held         []HeldRequest `json:"held,omitempty"`
	Rules        []PolicyRule  `json:"rules,omitempty"`
}

// PolicyListArgs requests a session's merged policy and held requests.
type PolicyListArgs struct {
	ID string `json:"id"`
}

// PolicyAddArgs adds a live allow or deny rule on a running session.
type PolicyAddArgs struct {
	ID     string   `json:"id"`
	Action string   `json:"action"` // "allow" or "deny"
	Door   string   `json:"door,omitempty"`
	Target string   `json:"target"`
	Once   bool     `json:"once,omitempty"`
	Count  int      `json:"count,omitempty"`
	HoldID string   `json:"hold_id,omitempty"`
	Tools  []string `json:"tools,omitempty"`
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
	Snapshot PolicySnapshot `json:"snapshot"`
}

// PolicyRuleID returns the deterministic spec 8.2 rule identifier: "g" followed
// by the first 6 lower-case base32 characters of SHA-256 over layer kind, layer
// name, action, door, target and mode.
func PolicyRuleID(layerKind, layerName, action, door, target, mode string) string {
	sum := sha256.Sum256([]byte(
		layerKind + "\n" + layerName + "\n" + action + "\n" + door + "\n" + target + "\n" + mode,
	))
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
	return "g" + enc[:6]
}

// NormalizeRepoOrigin strips scheme, userinfo, scp colon and .git suffix from a
// git remote URL so it matches [repos."<name>"] keys in config.toml.
func NormalizeRepoOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, prefix := range []string{"https://", "http://", "ssh://", "git://"} {
		if rest, ok := strings.CutPrefix(s, prefix); ok {
			s = rest
			if _, after, hasAt := strings.Cut(s, "@"); hasAt {
				s = after
			}
			break
		}
	}
	if !strings.Contains(s, "://") {
		if _, after, hasAt := strings.Cut(s, "@"); hasAt {
			s = after
		}
		if host, path, hasColon := strings.Cut(s, ":"); hasColon && !strings.Contains(host, "/") {
			s = host + "/" + strings.TrimPrefix(path, "/")
		}
	}
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, ".git")
	return strings.TrimSpace(s)
}
