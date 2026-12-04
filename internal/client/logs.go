package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/redact"
)

// logSecretResolveTimeout bounds non-interactive best-effort resolution of each
// [secrets] entry on the client for defence-in-depth log/bundle redaction.
const logSecretResolveTimeout = 3 * time.Second

// SessionLogs reads merged, redacted host-side logs (holder.log, supervisor.log
// and setup.log) for one session (DX 11, decision 0067).
func (c *Conn) SessionLogs(ctx context.Context, a api.SessionLogsArgs) (api.SessionLogsResult, error) {
	if err := c.requireFeature(api.FeatureLogs, "for logs", "helper_old"); err != nil {
		return api.SessionLogsResult{}, err
	}
	var out api.SessionLogsResult
	if err := c.Call(ctx, api.OpLogs, a, &out); err != nil {
		return api.SessionLogsResult{}, err
	}
	if out.Entries == nil {
		out.Entries = []api.SessionLogEntry{}
	}
	return out, nil
}

// WatchSessionLogs opens the streaming `logs.watch` bridge op on host h and
// calls emit for each existing and newly appended redacted session log entry
// until the stream ends or ctx is cancelled (DX 11, decision 0067).
func WatchSessionLogs(ctx context.Context, h Host, args api.SessionLogsArgs, emit func(api.SessionLogEntry) error) error {
	return watchBridgeJSONStream(ctx, h, api.OpLogsWatch, args, "session logs", emit)
}

// UnresolvedSecretWarning records one [secrets] entry whose value could not be
// resolved for best-effort client-side log or bundle redaction.
type UnresolvedSecretWarning struct {
	Name   string
	Reason string
}

// FormatUnresolvedSecretWarning summarises unresolved redaction secrets for
// user-facing warnings without including any secret values, or returns "" when
// warnings is empty.
func FormatUnresolvedSecretWarning(warnings []UnresolvedSecretWarning) string {
	if len(warnings) == 0 {
		return ""
	}
	parts := make([]string, 0, len(warnings))
	for _, w := range warnings {
		name := CleanLine(w.Name)
		reason := CleanLine(w.Reason)
		if reason != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", name, reason))
		} else {
			parts = append(parts, name)
		}
	}
	return fmt.Sprintf("could not resolve secret(s) %s for redaction, so literal values may not be replaced", strings.Join(parts, ", "))
}

// LogRedactor redacts session log entries on the client side using both
// resolved [secrets] values for the host/session and the shared token-shape
// rules from internal/redact (defence in depth alongside host-side redaction).
type LogRedactor struct {
	rules    []redact.Rule
	warnings []UnresolvedSecretWarning
}

// NewLogRedactor prepares a client-side log redactor from raw secret values.
func NewLogRedactor(values []string) *LogRedactor {
	return &LogRedactor{rules: redact.BuildRules(values, redact.Placeholder)}
}

// NewHostLogRedactorStrict loads config.toml strictly under ctx's Store and
// builds a client-side LogRedactor for h and sessionSecrets. Failed or timed-out
// secret commands keep best-effort redaction and are recorded on Warnings().
func NewHostLogRedactorStrict(ctx context.Context, h Host, sessionSecrets []string) (*LogRedactor, error) {
	s, err := storeFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	vals, warns, err := ResolveHostSecretValuesWithWarnings(ctx, s, h, sessionSecrets)
	if err != nil {
		return nil, err
	}
	defer clear(vals)
	r := NewLogRedactor(vals)
	r.warnings = warns
	return r, nil
}

// Warnings returns any secrets whose values could not be resolved when
// constructing r.
func (r *LogRedactor) Warnings() []UnresolvedSecretWarning {
	if r == nil || len(r.warnings) == 0 {
		return nil
	}
	return slices.Clone(r.warnings)
}

// Clear wipes the redactor's secret needles from memory.
func (r *LogRedactor) Clear() {
	if r == nil {
		return
	}
	redact.ClearRules(r.rules)
	r.rules = nil
}

// RedactEntry returns a copy of e with literal secret values and built-in
// credential token shapes replaced in Message and every field value.
func (r *LogRedactor) RedactEntry(e api.SessionLogEntry) api.SessionLogEntry {
	var rules []redact.Rule
	if r != nil {
		rules = r.rules
	}
	if e.Message != "" {
		b, _ := redact.Text([]byte(e.Message), rules)
		e.Message = string(b)
	}
	if len(e.Fields) > 0 {
		fields := make(map[string]string, len(e.Fields))
		for k, v := range e.Fields {
			if v != "" {
				b, _ := redact.Text([]byte(v), rules)
				v = string(b)
			}
			fields[k] = v
		}
		e.Fields = fields
	}
	return e
}

// ResolveHostSecretValues resolves non-interactively every secret value from
// [secrets] in s that applies to host h or appears in sessionSecrets. Callers
// that need to disclose incomplete redaction coverage should call
// ResolveHostSecretValuesWithWarnings.
func ResolveHostSecretValues(ctx context.Context, s Settings, h Host, sessionSecrets []string) []string {
	vals, _, _ := ResolveHostSecretValuesWithWarnings(ctx, s, h, sessionSecrets)
	return vals
}

// ResolveHostSecretValuesWithWarnings resolves non-interactively every secret
// value from [secrets] in s that applies to host h or appears in
// sessionSecrets. Failing, invalid or timed-out secret commands are skipped for
// best-effort coverage and returned in warnings so log and bundle callers can
// disclose incomplete redaction; parent context cancellation returns ctx.Err().
func ResolveHostSecretValuesWithWarnings(ctx context.Context, s Settings, h Host, sessionSecrets []string) ([]string, []UnresolvedSecretWarning, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	names := hostRedactionSecretNames(s, h, sessionSecrets)
	if len(names) == 0 {
		return nil, nil, nil
	}
	out := make([]string, 0, len(names))
	var warnings []UnresolvedSecretWarning
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			clear(out)
			return nil, nil, err
		}
		cfg, ok, err := s.SecretConfig(name)
		if err != nil {
			warnings = append(warnings, UnresolvedSecretWarning{Name: name, Reason: CleanLine(err.Error())})
			continue
		}
		if !ok || cfg.Run == "" {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, logSecretResolveTimeout)
		val, rerr := runSecret(rctx, name, cfg.Run, false)
		rctxErr := rctx.Err()
		cancel()
		if err := ctx.Err(); err != nil {
			clear(out)
			return nil, nil, err
		}
		if rerr != nil {
			reason := CleanLine(rerr.Error())
			if errors.Is(rctxErr, context.DeadlineExceeded) {
				reason = "timed out"
			}
			warnings = append(warnings, UnresolvedSecretWarning{Name: name, Reason: reason})
			continue
		}
		if val == "" {
			continue
		}
		out = append(out, string(val))
	}
	return out, warnings, nil
}

func hostRedactionSecretNames(s Settings, h Host, sessionSecrets []string) []string {
	seen := make(map[string]bool, len(sessionSecrets)+len(h.Secrets)+len(s.Secrets))
	var names []string
	add := func(name string) {
		if name == "" || seen[name] || !ValidSecretName(name) {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, n := range sessionSecrets {
		add(n)
	}
	for _, n := range h.Secrets {
		add(n)
	}
	for name := range s.Secrets {
		cfg, ok, err := s.SecretConfig(name)
		if !ok || err != nil || cfg.Run == "" {
			continue
		}
		if (len(cfg.OnHosts) == 0 && !h.IsSessionMachine()) || secretOnHostAllowed(cfg.OnHosts, h) {
			add(name)
		}
	}
	sort.Strings(names)
	return names
}
