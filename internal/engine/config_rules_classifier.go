package engine

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func validateClassifierSettings(
	abbrev string,
	base, c api.ClassifierConfig,
	effUnknown string,
	posFor func(key string) client.ConfigPos,
) []ConfigFinding {
	var out []ConfigFinding
	if v := c.Judge; v != "" {
		if _, err := api.ParseClassifierJudge(v); err != nil {
			pos := posFor("judge")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "classifier_judge_invalid",
				Message:     strings.TrimSuffix(api.ClassifierJudgeMessage(v), "."),
				Suggestions: suggestStrings(v, []string{api.ClassifierJudgeNone, api.ClassifierJudgeModel, api.ClassifierJudgeCommand}),
			})
		}
	}
	if v := c.Unsure; v != "" {
		if _, err := api.ParseClassifierUnsure(v); err != nil {
			pos := posFor("unsure")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "classifier_unsure_invalid",
				Message:     strings.TrimSuffix(api.ClassifierUnsureMessage(v), "."),
				Suggestions: suggestStrings(v, []string{api.ClassifierUnsureAsk, api.ClassifierUnsureDeny}),
			})
		}
	}
	if v := c.MaxScope; v != "" {
		if _, err := api.ParseClassifierMaxScope(v); err != nil {
			pos := posFor("max_scope")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "classifier_max_scope_invalid",
				Message:     strings.TrimSuffix(api.ClassifierMaxScopeMessage(v), "."),
				Suggestions: suggestStrings(v, []string{api.ClassifierScopeOnce, api.ClassifierScopeSession}),
			})
		}
	}
	if v := c.Timeout; v != "" {
		if _, _, err := api.ParseClassifierTimeout(v); err != nil {
			pos := posFor("timeout")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "classifier_timeout_invalid",
				Message:  strings.TrimSuffix(api.ClassifierTimeoutMessage(v), "."),
			})
		}
	}
	if c.Rate != 0 {
		if _, err := api.ParseClassifierRate(c.Rate); err != nil {
			pos := posFor("rate")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "classifier_rate_invalid",
				Message:  strings.TrimSuffix(api.ClassifierRateMessage(c.Rate), "."),
			})
		}
	}
	if v := c.Endpoint; v != "" {
		if _, err := api.CheckClassifierEndpoint(v); err != nil {
			pos := posFor("endpoint")
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "classifier_endpoint_invalid",
				Message:  msg,
			})
		}
	}
	if strings.ContainsAny(c.Command, "\x00\r\n") {
		pos := posFor("command")
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "classifier_invalid",
			Message:  "classifier.command must not contain control characters",
		})
	}
	if strings.ContainsAny(c.Popularity, "\x00\r\n") {
		pos := posFor("popularity")
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "classifier_invalid",
			Message:  "classifier.popularity must not contain control characters",
		})
	}
	if len(out) == 0 && isClassifyUnknown(effUnknown) {
		merged := client.MergeClassifierConfig(base, c)
		if _, err := api.ValidateClassifierConfig(merged, true); err != nil {
			pos := posFor("judge")
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "classifier_invalid",
				Message:  msg,
			})
		}
	}
	return out
}

func isClassifyUnknown(v string) bool {
	u, err := api.ParseNetworkUnknown(v)
	return err == nil && u == "classify"
}
