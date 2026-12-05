// Package render formats wire types from internal/api into terminal-safe human
// display strings shared by the CLI and launcher.
package render

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

const policyLogCleanMax = 256

// PolicyLogFormatted holds the terminal-cleaned human representation of one
// policy log entry, shared by `policy log` and the launcher's policy log sheet.
type PolicyLogFormatted struct {
	Door    string
	Action  string
	Summary string
	Warn    bool
}

// FormatPolicyLog converts e into cleaned, human-readable door, action and
// summary fields.
func FormatPolicyLog(e api.PolicyLogEntry) PolicyLogFormatted {
	door := api.CleanText(api.PolicyLogEntryDoor(e), 12)
	if door == "" {
		door = "wall"
	}
	ev := strings.ToLower(strings.TrimSpace(e.Event))
	d := api.ParsePolicyLogDetail(e)

	switch {
	case ev == "egress" && d != nil:
		return formatEgressPolicyLog(door, d)
	case ev == "egress_allowed" || ev == "egress_denied" || ev == "egress_held":
		return formatLegacyEgressPolicyLog(door, ev, d)
	case ev == "policy_allow" || ev == "policy_deny" || ev == "policy_rm":
		return formatPolicyRuleLog(door, ev, d)
	case ev == "policy_refuse" || strings.HasPrefix(ev, "hold_"):
		return formatHoldLog(door, ev, d)
	case ev == "pull" || ev == "pulled":
		return formatPullLog(door, ev, d)
	case strings.HasPrefix(ev, "port_"):
		return formatPortLog(door, ev, d)
	case ev == "ssh_key_armed" || ev == "ssh_sign" || ev == "ssh_open" || ev == "ssh_close":
		return formatSSHLog(door, ev, d)
	case ev == "secrets_armed" || ev == "secret_exposed" || ev == "decoy":
		return formatSecretLog(door, ev, d)
	case ev == "exec" || ev == "exec_open" || ev == "spawn" || ev == "kill":
		return formatExecLog(door, ev, d)
	case ev == "sftp_open" || ev == "upload":
		return formatSFTPLog(door, ev, d)
	default:
		return formatWallPolicyLog(door, ev, e, d)
	}
}

// FormatPolicyLogLine formats e as one aligned plain-text line in loc.
func FormatPolicyLogLine(e api.PolicyLogEntry, loc *time.Location) string {
	ts := FormatLogTime(e.Time, loc)
	p := FormatPolicyLog(e)
	if p.Summary == "" {
		return fmt.Sprintf("%s  %-6s  %s", ts, p.Door, p.Action)
	}
	return fmt.Sprintf("%s  %-6s  %-7s  %s", ts, p.Door, p.Action, p.Summary)
}

// FormatLogTime formats an RFC 3339 log timestamp as HH:MM:SS in loc, or
// "--:--:--" when missing or invalid. Shared by policy logs and session logs.
func FormatLogTime(raw string, loc *time.Location) string {
	if raw == "" {
		return "--:--:--"
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "--:--:--"
	}
	if loc == nil {
		loc = time.UTC
	}
	return t.In(loc).Format("15:04:05")
}

func formatEgressPolicyLog(door string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := egressAction(d)
	if d.Rule == "secret_minted" {
		return formatSecretMintedLog(door, d)
	}
	if d.Rule == "oauth_refresh" {
		return formatOAuthRefreshLog(door, d)
	}
	var parts []string
	if target := formatEgressTarget(d); target != "" {
		parts = append(parts, target)
	}
	if req := formatEgressRequest(d); req != "" {
		parts = append(parts, req)
	}
	if d.Status > 0 && action == "allow" && !strings.EqualFold(d.Method, "CONNECT") {
		parts = append(parts, strconv.Itoa(d.Status))
	}
	if tok := formatPolicyLogTokens(d); tok != "" {
		parts = append(parts, tok)
	}
	if d.Secret != "" {
		parts = append(parts, "secret="+cleanLogVal(d.Secret))
	}
	parts = appendEgressOutcome(parts, action, d)
	return PolicyLogFormatted{
		Door:    door,
		Action:  action,
		Summary: strings.Join(parts, "  "),
		Warn:    warn,
	}
}

func egressAction(d *api.PolicyLogDetail) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(d.Decision)) {
	case "allow", "allow-unknown":
		return "allow", false
	case "deny":
		return "deny", true
	case "error":
		return "error", true
	case "":
		return "egress", false
	default:
		a := cleanLogVal(d.Decision)
		return a, a != "allow"
	}
}

func formatEgressTarget(d *api.PolicyLogDetail) string {
	host := cleanLogVal(d.Host)
	if host == "" {
		return ""
	}
	if d.Kind == "dns" {
		return "dns " + host
	}
	if d.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(d.Port))
	}
	return host
}

func formatEgressRequest(d *api.PolicyLogDetail) string {
	method := cleanLogVal(d.Method)
	path := cleanLogVal(d.Path)
	switch {
	case method != "" && path != "":
		return method + " " + path
	case method != "":
		return method
	case path != "":
		return path
	default:
		return ""
	}
}

func formatPolicyLogTokens(d *api.PolicyLogDetail) string {
	if d.Tokens == nil || d.Tokens.TotalTokens <= 0 {
		return ""
	}
	prefix := ""
	if d.UsageKind == "estimate" || d.Tokens.Estimated {
		prefix = "~"
	}
	return fmt.Sprintf("%s%d tokens", prefix, d.Tokens.TotalTokens)
}

func appendEgressOutcome(parts []string, action string, d *api.PolicyLogDetail) []string {
	reason := cleanLogVal(d.Reason)
	rule := cleanLogVal(d.Rule)
	if action == "deny" || action == "error" {
		if reason != "" {
			parts = append(parts, reason)
		}
		if rule != "" && rule != "range" && rule != "invalid" && !strings.Contains(reason, rule) {
			parts = append(parts, "("+rule+")")
		}
		return parts
	}
	if rule != "" {
		parts = append(parts, "("+rule+")")
	}
	if reason != "" && d.Kind == "dns" && reason != "synthetic" {
		parts = append(parts, reason)
	}
	return parts
}

func formatSecretMintedLog(door string, d *api.PolicyLogDetail) PolicyLogFormatted {
	n := max(d.Minted, 1)
	noun := "tokens"
	if n == 1 {
		noun = "token"
	}
	parts := []string{fmt.Sprintf("%d %s redacted", n, noun)}
	if target := formatEgressTarget(d); target != "" {
		parts = append(parts, target)
	}
	if req := formatEgressRequest(d); req != "" {
		parts = append(parts, req)
	}
	if d.Secret != "" {
		parts = append(parts, "secret="+cleanLogVal(d.Secret))
	}
	return PolicyLogFormatted{Door: door, Action: "minted", Summary: strings.Join(parts, "  "), Warn: true}
}

func formatOAuthRefreshLog(door string, d *api.PolicyLogDetail) PolicyLogFormatted {
	warn := strings.ToLower(d.Decision) != "allow"
	action := "refresh"
	if warn {
		action = "error"
	}
	var parts []string
	if d.Secret != "" {
		parts = append(parts, cleanLogVal(d.Secret))
	}
	if d.Reason != "" {
		parts = append(parts, cleanLogVal(d.Reason))
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: strings.Join(parts, "  "), Warn: warn}
}

func formatLegacyEgressPolicyLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := "allow", false
	switch ev {
	case "egress_denied":
		action, warn = "deny", true
	case "egress_held":
		action, warn = "held", true
	}
	summary := ""
	if d != nil {
		if d.Host != "" && d.Port > 0 {
			summary = net.JoinHostPort(cleanLogVal(d.Host), strconv.Itoa(d.Port))
		} else if d.Target != "" {
			summary = cleanLogVal(d.Target)
		}
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: summary, Warn: warn}
}

func formatPolicyRuleLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := "allow", false
	switch ev {
	case "policy_deny":
		action, warn = "deny", true
	case "policy_rm":
		action = "rm"
	}
	target := ""
	if d != nil {
		target = cleanLogVal(d.Target)
	}
	summary := "(session rule)"
	if target != "" {
		summary = target + "  (session rule)"
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: summary, Warn: warn}
}

func formatHoldLog(door, ev string, d *api.PolicyLogDetail) PolicyLogFormatted {
	action, warn := "refuse", true
	if strings.HasPrefix(ev, "hold_") {
		action = cleanLogVal(strings.TrimPrefix(ev, "hold_"))
		warn = action == "deny" || action == "refuse"
	}
	summary := ""
	if d != nil && d.HoldID != "" {
		summary = "hold " + cleanLogVal(d.HoldID)
	}
	return PolicyLogFormatted{Door: door, Action: action, Summary: summary, Warn: warn}
}
