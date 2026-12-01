package client

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/redact"
)

// logSecretResolveTimeout bounds non-interactive best-effort resolution of each
// [secrets] entry on the client for defence-in-depth log/bundle redaction.
const logSecretResolveTimeout = 3 * time.Second

// SessionLogs reads merged, redacted host-side logs (holder.log, supervisor.log
// and setup.log) for one session (DX 11, decision 0067).
func (c *Conn) SessionLogs(ctx context.Context, a api.SessionLogsArgs) (api.SessionLogsResult, error) {
	if !c.HasFeature(api.FeatureLogs) {
		return api.SessionLogsResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for logs",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "helper_old",
		}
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

// LogRedactor redacts session log entries on the client side using both
// resolved [secrets] values for the host/session and the shared token-shape
// rules from internal/redact (defence in depth alongside host-side redaction).
type LogRedactor struct {
	rules []redact.Rule
}

// NewLogRedactor prepares a client-side log redactor from raw secret values.
func NewLogRedactor(values []string) *LogRedactor {
	return &LogRedactor{rules: redact.BuildRules(values, redact.Placeholder)}
}

// NewHostLogRedactorStrict loads config.toml strictly under ctx's Store and
// builds a client-side LogRedactor for h and sessionSecrets.
func NewHostLogRedactorStrict(ctx context.Context, h Host, sessionSecrets []string) (*LogRedactor, error) {
	s, err := storeFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return nil, err
	}
	vals := ResolveHostSecretValues(ctx, s, h, sessionSecrets)
	defer clear(vals)
	return NewLogRedactor(vals), nil
}

// NewHostLogRedactor resolves non-interactive [secrets] values applicable to h
// and sessionSecrets from config.toml and returns a client-side LogRedactor.
// When config.toml cannot be read or parsed, it logs a warning and falls back
// to built-in credential token-shape rules.
func NewHostLogRedactor(ctx context.Context, h Host, sessionSecrets []string) *LogRedactor {
	st := storeFromContext(ctx)
	s, err := st.LoadSettingsStrict()
	if err != nil {
		DebugLog().Warn("cannot read config.toml for log redaction; using built-in secret rules only", "path", st.SettingsPath(), "err", err)
		return NewLogRedactor(nil)
	}
	vals := ResolveHostSecretValues(ctx, s, h, sessionSecrets)
	defer clear(vals)
	return NewLogRedactor(vals)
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
// [secrets] in s that applies to host h or appears in sessionSecrets. Failing,
// missing or slow secret commands are skipped so logs and bundles never fail
// when an unrelated credential source is unavailable.
func ResolveHostSecretValues(ctx context.Context, s Settings, h Host, sessionSecrets []string) []string {
	names := hostRedactionSecretNames(s, h, sessionSecrets)
	if len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		cfg, ok, err := s.SecretConfig(name)
		if !ok || err != nil || cfg.Run == "" {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, logSecretResolveTimeout)
		val, rerr := runSecret(rctx, name, cfg.Run, false)
		cancel()
		if rerr != nil || val == "" {
			continue
		}
		out = append(out, string(val))
	}
	return out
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
		if len(cfg.OnHosts) == 0 || slices.Contains(cfg.OnHosts, h.Name) {
			add(name)
		}
	}
	sort.Strings(names)
	return names
}
