package render

import (
	"fmt"
	"math"
	"strings"
)

// FormatMemoryUsage formats live memory usage against an optional cap as one
// source of truth for `show`, the launcher detail line and peek header (e.g.
// "2.1 of 2.9 GiB", "6.1 of 8 GiB", "942 MiB of 2.9 GiB", or "612 MiB" when
// uncapped). Returns "" when current <= 0.
func FormatMemoryUsage(current, maxBytes int64) string {
	if current <= 0 {
		return ""
	}
	cur := formatBinarySize(current)
	if maxBytes <= 0 {
		return cur
	}
	lim := formatBinarySize(maxBytes)
	for _, unit := range []string{" GiB", " MiB", " KiB"} {
		if strings.HasSuffix(cur, unit) && strings.HasSuffix(lim, unit) {
			return strings.TrimSuffix(cur, unit) + " of " + lim
		}
	}
	return cur + " of " + lim
}

func formatBinarySize(b int64) string {
	const mib, gib = 1 << 20, 1 << 30
	switch {
	case b >= gib:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(b)/gib), ".0") + " GiB"
	case b >= mib:
		return fmt.Sprintf("%d MiB", b>>20)
	default:
		return fmt.Sprintf("%d KiB", b>>10)
	}
}

// FormatCPUPercent formats a live session CPU percentage for display (e.g.
// "40%", "0%", "140%"), or "" when absent or invalid.
func FormatCPUPercent(pct *float64) string {
	if pct == nil || math.IsNaN(*pct) || math.IsInf(*pct, 0) || *pct < 0 {
		return ""
	}
	return fmt.Sprintf("%.0f%%", math.Round(*pct))
}
