package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func validateSandboxCaches(abbrev string, rules []string, pos client.ConfigPos, label string) []ConfigFinding {
	if len(rules) == 0 {
		return nil
	}
	var out []ConfigFinding
	for _, rule := range rules {
		if _, _, err := sandbox.ParseCacheRule(rule); err != nil {
			msg := err.Error()
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			msg = strings.TrimSuffix(msg, ".")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "cache_path_invalid",
				Message:  fmt.Sprintf("%s: %s", label, msg),
			})
		}
	}
	return out
}

func validatePlacementSettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	pl := s.Placement
	if v := pl.Strategy; v != "" && v != client.StrategySpread && v != client.StrategyPack {
		pos := ins.Pos("placement", "strategy")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`placement.strategy must be "spread" or "pack", not %q`, v),
			Suggestions: suggestStrings(v, []string{client.StrategySpread, client.StrategyPack}),
		})
	}
	if v := pl.Wake; v != "" && v != client.WakeAsk && v != client.WakeAlways && v != client.WakeNever {
		pos := ins.Pos("placement", "wake")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`placement.wake must be "ask", "always" or "never", not %q`, v),
			Suggestions: suggestStrings(v, []string{client.WakeAsk, client.WakeAlways, client.WakeNever}),
		})
	}
	for _, name := range pl.Prefer {
		if !client.ValidHostName(name) {
			pos := ins.Pos("placement", "prefer")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("placement.prefer %q cannot name a host", name),
			})
		}
	}
	return out
}

func validateHostPlace(abbrev string, idx int, h client.Host, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	label := hostLabel(h, idx)
	if h.Provider != nil {
		if c := h.Provider.Cost; c != "" && c != client.CostFree && c != client.CostPaid {
			pos := ins.HostPos(idx, "provider", "cost")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`host %q provider.cost must be "free" or "paid", not %q`, label, c),
				Suggestions: suggestStrings(c, []string{client.CostFree, client.CostPaid}),
			})
		}
	}
	if h.Place == nil {
		return out
	}
	pl := h.Place
	if c := pl.Cost; c != "" && c != client.CostFree && c != client.CostPaid {
		pos := ins.HostPos(idx, "place", "cost")
		out = append(out, ConfigFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q place.cost must be "free" or "paid", not %q`, label, c),
			Suggestions: suggestStrings(c, []string{client.CostFree, client.CostPaid}),
		})
	}
	if pl.MaxSandboxes < 0 {
		pos := ins.HostPos(idx, "place", "max_sandboxes")
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "bad_value",
			Message:  fmt.Sprintf("host %q place.max_sandboxes must be 0 or greater, not %d", label, pl.MaxSandboxes),
		})
	}
	for _, f := range pl.Features {
		if !validPlaceFeature(f) {
			pos := ins.HostPos(idx, "place", "features")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("host %q place.features has invalid feature %q", label, f),
			})
		}
	}
	for _, f := range pl.Mandatory {
		if !validPlaceFeature(f) {
			pos := ins.HostPos(idx, "place", "mandatory")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("host %q place.mandatory has invalid feature %q", label, f),
			})
		}
	}
	return out
}

func validPlaceFeature(f string) bool {
	s := strings.TrimSpace(f)
	return s != "" && s == f && !strings.ContainsAny(s, " \t\r\n=,")
}

func validateSecrets(abbrev string, secrets map[string]any, ins *client.TOMLInspection) []ConfigFinding {
	if len(secrets) == 0 {
		return nil
	}
	names := make([]string, 0, len(secrets))
	for k := range secrets {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []ConfigFinding
	for _, name := range names {
		pos := ins.Pos("secrets", name)
		if !client.ValidSecretName(name) {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("%q cannot name a secret in [secrets]", name),
			})
		}
		raw := secrets[name]
		switch raw.(type) {
		case string, map[string]any:
		default:
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "wrong_type",
				Message:  fmt.Sprintf("secret %q in [secrets] must be a command string or a [secrets.%s] table", name, name),
			})
			continue
		}
		cfg, err := client.ParseSecretConfig(name, raw)
		if err != nil {
			code := "bad_value"
			if strings.HasPrefix(err.Error(), "unknown key ") {
				code = "unknown_key"
			} else if strings.Contains(err.Error(), " must be ") {
				code = "wrong_type"
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     code,
				Message:  err.Error(),
			})
			continue
		}
		if strings.TrimSpace(cfg.Run) == "" {
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  fmt.Sprintf("secret %q in [secrets] has an empty command", name),
			})
		}
	}
	return out
}
