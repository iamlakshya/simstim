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
	cur := FormatBytes(current)
	if maxBytes <= 0 {
		return cur
	}
	lim := FormatBytes(maxBytes)
	for _, unit := range []string{" GiB", " MiB", " KiB", " B"} {
		if strings.HasSuffix(cur, unit) && strings.HasSuffix(lim, unit) {
			return strings.TrimSuffix(cur, unit) + " of " + lim
		}
	}
	return cur + " of " + lim
}

// FormatBytes formats a byte count in binary units (B, KiB, MiB, GiB) for
// display across the CLI, policy log and launcher. Negative values are clamped
// to 0 B.
func FormatBytes(b int64) string {
	const kib, mib, gib = 1 << 10, 1 << 20, 1 << 30
	if b < 0 {
		b = 0
	}
	switch {
	case b >= gib:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(b)/gib), ".0") + " GiB"
	case b >= mib:
		return fmt.Sprintf("%d MiB", b>>20)
	case b >= kib:
		return fmt.Sprintf("%d KiB", b>>10)
	default:
		return fmt.Sprintf("%d B", b)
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
