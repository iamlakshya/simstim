package cli

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/client"
)

func validatePlacementSettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	pl := s.Placement
	if v := pl.Strategy; v != "" && v != client.StrategySpread && v != client.StrategyPack {
		pos := ins.Pos("placement", "strategy")
		out = append(out, configFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`placement.strategy must be "spread" or "pack", not %q`, v),
			Suggestions: suggestFromStrings(v, []string{client.StrategySpread, client.StrategyPack}),
		})
	}
	if v := pl.Wake; v != "" && v != client.WakeAsk && v != client.WakeAlways && v != client.WakeNever {
		pos := ins.Pos("placement", "wake")
		out = append(out, configFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`placement.wake must be "ask", "always" or "never", not %q`, v),
			Suggestions: suggestFromStrings(v, []string{client.WakeAsk, client.WakeAlways, client.WakeNever}),
		})
	}
	for _, name := range pl.Prefer {
		if !client.ValidHostName(name) {
			pos := ins.Pos("placement", "prefer")
			out = append(out, configFinding{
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

func validateHostPlace(abbrev string, idx int, h client.Host, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	label := hostLabel(h, idx)
	if h.Provider != nil {
		if c := h.Provider.Cost; c != "" && c != client.CostFree && c != client.CostPaid {
			pos := ins.HostPos(idx, "provider", "cost")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`host %q provider.cost must be "free" or "paid", not %q`, label, c),
				Suggestions: suggestFromStrings(c, []string{client.CostFree, client.CostPaid}),
			})
		}
	}
	if h.Place == nil {
		return out
	}
	pl := h.Place
	if c := pl.Cost; c != "" && c != client.CostFree && c != client.CostPaid {
		pos := ins.HostPos(idx, "place", "cost")
		out = append(out, configFinding{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "bad_value",
			Message:     fmt.Sprintf(`host %q place.cost must be "free" or "paid", not %q`, label, c),
			Suggestions: suggestFromStrings(c, []string{client.CostFree, client.CostPaid}),
		})
	}
	if pl.MaxSandboxes < 0 {
		pos := ins.HostPos(idx, "place", "max_sandboxes")
		out = append(out, configFinding{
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
			out = append(out, configFinding{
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
			out = append(out, configFinding{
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
