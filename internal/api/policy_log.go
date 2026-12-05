package api

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"time"
)

// PolicyLogDetail holds structured, redacted fields parsed from a session's
// trusted audit log entry for `policy log --json` and human rendering.
// Field names follow CLI spec 7.2 (snake_case, _bytes suffixes, no nested v).
type PolicyLogDetail struct {
	Decision          string      `json:"decision,omitempty"`
	Kind              string      `json:"kind,omitempty"`
	Host              string      `json:"host,omitempty"`
	Port              int         `json:"port,omitempty"`
	Mode              string      `json:"mode,omitempty"`
	Method            string      `json:"method,omitempty"`
	Path              string      `json:"path,omitempty"`
	Status            int         `json:"status,omitempty"`
	Rule              string      `json:"rule,omitempty"`
	Reason            string      `json:"reason,omitempty"`
	Target            string      `json:"target,omitempty"`
	HoldID            string      `json:"hold_id,omitempty"`
	Secret            string      `json:"secret,omitempty"`
	Secrets           []string    `json:"secrets,omitempty"`
	Routes            int         `json:"routes,omitempty"`
	Route             string      `json:"route,omitempty"`
	Subscription      string      `json:"subscription,omitempty"`
	Minted            int         `json:"minted,omitempty"`
	UpBytes           int64       `json:"up_bytes,omitempty"`
	DownBytes         int64       `json:"down_bytes,omitempty"`
	Tokens            *TokenUsage `json:"tokens,omitempty"`
	UsageKind         string      `json:"usage_kind,omitempty"`
	BudgetUsedBytes   int64       `json:"budget_used_bytes,omitempty"`
	BudgetLimitBytes  int64       `json:"budget_limit_bytes,omitempty"`
	BudgetUsedTokens  int64       `json:"budget_used_tokens,omitempty"`
	BudgetLimitTokens int64       `json:"budget_limit_tokens,omitempty"`
	Empty             *bool       `json:"empty,omitempty"`
	SizeBytes         int64       `json:"size_bytes,omitempty"`
	Head              string      `json:"head,omitempty"`
	Repos             []string    `json:"repos,omitempty"`
	Key               string      `json:"key,omitempty"`
	Fingerprint       string      `json:"fingerprint,omitempty"`
	Algorithm         string      `json:"algorithm,omitempty"`
	HostKey           string      `json:"host_key,omitempty"`
	HostKeyType       string      `json:"host_key_type,omitempty"`
	Command           string      `json:"command,omitempty"`
	Agent             string      `json:"agent,omitempty"`
	File              string      `json:"file,omitempty"`
	Children          []string    `json:"children,omitempty"`
	Name              string      `json:"name,omitempty"`
	Direction         string      `json:"direction,omitempty"`
	FrameType         string      `json:"frame_type,omitempty"`
	Message           string      `json:"message,omitempty"`
}

// EgressAuditEvent is one JSON audit line emitted by the egress process for
// each flow, HTTP request or DNS query (spec 7.2) and decoded from audit.jsonl
// for "egress" policy log entries. It never carries query strings, header
// values or bodies.
type EgressAuditEvent struct {
	V           int         `json:"v"`
	T           time.Time   `json:"t"`
	Kind        string      `json:"kind"` // "net" or "dns"
	Host        string      `json:"host"`
	Port        int         `json:"port,omitempty"`
	Mode        string      `json:"mode,omitempty"` // "splice", "intercept", "http", "gateway", "dns"
	Method      string      `json:"method,omitempty"`
	Path        string      `json:"path,omitempty"`
	Status      int         `json:"status,omitempty"`
	Up          int64       `json:"up,omitempty"`
	Down        int64       `json:"down,omitempty"`
	Rule        string      `json:"rule,omitempty"`
	Secret      string      `json:"secret,omitempty"`
	Decision    string      `json:"decision"` // "allow", "allow-unknown", "deny", "error"
	Why         string      `json:"why,omitempty"`
	Usage       *TokenUsage `json:"tokens,omitempty"`
	UsageKind   string      `json:"usage,omitempty"` // "reported" or "estimate"
	BudgetUsed  int64       `json:"budget_used,omitempty"`
	BudgetLimit int64       `json:"budget_limit,omitempty"`
	Minted      int         `json:"minted,omitempty"`
}

type wireSSHSignAudit struct {
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm"`
	HostKey     string `json:"host_key"`
	HostKeyType string `json:"host_key_type"`
}

// PolicyLogEntryDoor resolves the effective policy log door for e, refining
// broad audit event names such as "egress" (into push, secret, model or net)
// and "policy_allow"/"policy_deny" (when prefixed with a door name).
func PolicyLogEntryDoor(e PolicyLogEntry) string {
	ev := strings.ToLower(strings.TrimSpace(e.Event))
	if ev == "egress" {
		if d := parseEgressDetail(e.Detail); d != nil {
			return egressDetailDoor(d)
		}
	}
	if ev == "policy_allow" || ev == "policy_deny" {
		if prefix, _, ok := splitDoorPrefix(e.Detail); ok {
			return prefix
		}
	}
	if door := strings.ToLower(strings.TrimSpace(e.Door)); door != "" {
		return door
	}
	return AuditEventDoor(e.Event)
}

func egressDetailDoor(d *PolicyLogDetail) string {
	if d.Rule == "push_door" || d.Rule == "service:receive_pack" || strings.HasSuffix(d.Path, "/git-receive-pack") {
		return "push"
	}
	if d.Rule == "secret_minted" || d.Rule == "secret_misuse" || d.Rule == "decoy" || d.Rule == "oauth_refresh" {
		return "secret"
	}
	if d.Mode == "gateway" || strings.HasPrefix(d.Rule, "model_") || d.Tokens != nil {
		return "model"
	}
	return "net"
}

// ParsePolicyLogDetail converts an audit log entry's raw wire Detail string
// into a structured PolicyLogDetail object, or nil when the entry carries no
// detail payload.
func ParsePolicyLogDetail(e PolicyLogEntry) *PolicyLogDetail {
	raw := strings.TrimSpace(e.Detail)
	ev := strings.ToLower(strings.TrimSpace(e.Event))
	if raw == "" {
		return nil
	}
	if ev == "egress" {
		if d := parseEgressDetail(raw); d != nil {
			return d
		}
	}
	if ev == "ssh_sign" {
		if d := parseSSHSignDetail(raw); d != nil {
			return d
		}
	}
	return parseStructuredEventDetail(ev, raw)
}

func parseEgressDetail(raw string) *PolicyLogDetail {
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	var w EgressAuditEvent
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return nil
	}
	if w.Kind == "" && w.Host == "" && w.Decision == "" && w.Rule == "" {
		return nil
	}
	d := &PolicyLogDetail{
		Decision:  w.Decision,
		Kind:      w.Kind,
		Host:      w.Host,
		Port:      w.Port,
		Mode:      w.Mode,
		Method:    w.Method,
		Path:      w.Path,
		Status:    w.Status,
		Rule:      w.Rule,
		Reason:    w.Why,
		Secret:    w.Secret,
		Minted:    w.Minted,
		UpBytes:   w.Up,
		DownBytes: w.Down,
		UsageKind: w.UsageKind,
	}
	if w.Usage != nil {
		cp := *w.Usage
		d.Tokens = &cp
	}
	if w.BudgetUsed > 0 || w.BudgetLimit > 0 {
		if w.Rule == "upload_budget" {
			d.BudgetUsedBytes = w.BudgetUsed
			d.BudgetLimitBytes = w.BudgetLimit
		} else {
			d.BudgetUsedTokens = w.BudgetUsed
			d.BudgetLimitTokens = w.BudgetLimit
		}
	}
	return d
}

func parseSSHSignDetail(raw string) *PolicyLogDetail {
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	var w wireSSHSignAudit
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return nil
	}
	if w.Key == "" && w.Fingerprint == "" && w.Algorithm == "" {
		return nil
	}
	return &PolicyLogDetail{
		Decision:    "sign",
		Key:         w.Key,
		Fingerprint: w.Fingerprint,
		Algorithm:   w.Algorithm,
		HostKey:     w.HostKey,
		HostKeyType: w.HostKeyType,
	}
}

func parseStructuredEventDetail(ev, raw string) *PolicyLogDetail {
	switch ev {
	case "egress_allowed", "egress_denied", "egress_held":
		return parseLegacyEgressDetail(ev, raw)
	case "policy_allow", "policy_deny", "policy_rm":
		return parsePolicyRuleDetail(ev, raw)
	case "policy_refuse":
		return &PolicyLogDetail{Decision: "refuse", HoldID: raw}
	case "pull":
		return parsePullDetail(raw)
	case "pulled":
		return &PolicyLogDetail{Repos: splitCSV(raw)}
	case "port_grant", "port_revoke", "port_connect", "port_refused":
		return parsePortDetail(ev, raw)
	case "ssh_key_armed":
		return parseSSHKeyArmedDetail(raw)
	case "secrets_armed":
		return parseSecretsArmedDetail(raw)
	case "secret_exposed":
		return &PolicyLogDetail{Decision: "exposed", Secrets: splitCSV(raw)}
	case "decoy":
		return &PolicyLogDetail{Decision: "deny", Reason: raw}
	case "exec", "exec_open":
		return &PolicyLogDetail{Command: raw}
	case "spawn":
		return &PolicyLogDetail{Agent: raw}
	case "upload":
		return &PolicyLogDetail{File: raw}
	case "fork":
		return &PolicyLogDetail{Children: splitCSV(raw)}
	case "fork_failed":
		return &PolicyLogDetail{Decision: "error", Reason: raw}
	case "rename":
		return &PolicyLogDetail{Name: raw}
	case "frame_refused":
		return parseFrameRefusedDetail(raw)
	case "wall_downgraded", "stop", "host_stop", "idle_stop", "pause_memory", "idle_pause_memory", "resume_memory", "resume_memory_fallback", "max_run", "disk_full", "disk_full_stop", "kill":
		return &PolicyLogDetail{Reason: raw}
	}
	if strings.HasPrefix(ev, "hold_") {
		return &PolicyLogDetail{Decision: strings.TrimPrefix(ev, "hold_"), HoldID: raw}
	}
	return parseFallbackDetail(raw)
}

func parseLegacyEgressDetail(ev, raw string) *PolicyLogDetail {
	dec := "allow"
	switch ev {
	case "egress_denied":
		dec = "deny"
	case "egress_held":
		dec = "held"
	}
	d := &PolicyLogDetail{Decision: dec, Kind: "net"}
	if h, p, ok := splitHostPortInt(raw); ok {
		d.Host, d.Port = h, p
		return d
	}
	d.Target = raw
	return d
}

func parsePolicyRuleDetail(ev, raw string) *PolicyLogDetail {
	dec := "allow"
	switch ev {
	case "policy_deny":
		dec = "deny"
	case "policy_rm":
		dec = "remove"
	}
	target := raw
	if _, rest, ok := splitDoorPrefix(raw); ok {
		target = rest
	}
	return &PolicyLogDetail{Decision: dec, Target: target}
}

func parsePullDetail(raw string) *PolicyLogDetail {
	d := &PolicyLogDetail{}
	for _, tok := range strings.Fields(raw) {
		if tok == "stopped-sandbox" {
			d.Mode = "stopped"
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "empty":
			if b, err := strconv.ParseBool(v); err == nil {
				d.Empty = &b
			}
		case "size":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
				d.SizeBytes = n
			}
		case "head":
			d.Head = v
		}
	}
	if d.Mode == "" && d.Empty == nil && d.SizeBytes == 0 && d.Head == "" {
		d.Message = raw
	}
	return d
}

func parsePortDetail(ev, raw string) *PolicyLogDetail {
	dec := strings.TrimPrefix(ev, "port_")
	if dec == "refused" {
		dec = "refuse"
	}
	d := &PolicyLogDetail{Decision: dec}
	fields := strings.Fields(raw)
	if len(fields) >= 2 && fields[0] == "port" {
		if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 {
			d.Port = p
			if len(fields) > 2 {
				d.Reason = strings.Join(fields[2:], " ")
			}
			return d
		}
	}
	d.Message = raw
	return d
}

func parseSSHKeyArmedDetail(raw string) *PolicyLogDetail {
	d := &PolicyLogDetail{Decision: "armed"}
	for _, tok := range strings.Fields(raw) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "key":
			d.Key = v
		case "fingerprint":
			d.Fingerprint = v
		}
	}
	if d.Key == "" && d.Fingerprint == "" {
		d.Message = raw
	}
	return d
}

func parseSecretsArmedDetail(raw string) *PolicyLogDetail {
	d := &PolicyLogDetail{Decision: "armed"}
	for _, tok := range strings.Fields(raw) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "routes":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				d.Routes = n
			}
		case "route":
			d.Route = v
		case "subscription":
			d.Subscription = v
		}
	}
	if d.Routes == 0 && d.Route == "" && d.Subscription == "" {
		d.Message = raw
	}
	return d
}

func parseFrameRefusedDetail(raw string) *PolicyLogDetail {
	d := &PolicyLogDetail{Decision: "refuse"}
	fields := strings.Fields(raw)
	if len(fields) == 3 && fields[1] == "frame" {
		d.Direction = fields[0]
		d.FrameType = fields[2]
		return d
	}
	d.Reason = raw
	return d
}

func parseFallbackDetail(raw string) *PolicyLogDetail {
	// Never embed raw JSON text inside detail.message; try parsing known
	// structured shapes if an unknown event carried a JSON object.
	if strings.HasPrefix(raw, "{") {
		if d := parseEgressDetail(raw); d != nil {
			return d
		}
		if d := parseSSHSignDetail(raw); d != nil {
			return d
		}
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil {
			if msg, ok := obj["reason"].(string); ok && msg != "" {
				return &PolicyLogDetail{Reason: msg}
			}
			if msg, ok := obj["message"].(string); ok && msg != "" {
				return &PolicyLogDetail{Message: msg}
			}
			return nil
		}
	}
	return &PolicyLogDetail{Message: raw}
}

func splitDoorPrefix(raw string) (door, target string, ok bool) {
	prefix, rest, found := strings.Cut(raw, ":")
	if !found || rest == "" {
		return "", raw, false
	}
	p := strings.ToLower(strings.TrimSpace(prefix))
	if !ValidPolicyLogDoor(p) {
		return "", raw, false
	}
	return p, rest, true
}

func splitHostPortInt(raw string) (string, int, bool) {
	h, pStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 {
		return "", 0, false
	}
	return h, p, true
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
