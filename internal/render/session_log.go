package render

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// FormatSessionLogLine renders one session log entry as a single aligned,
// terminal-cleaned line in loc.
func FormatSessionLogLine(e api.SessionLogEntry, loc *time.Location) string {
	ts := FormatLogTime(e.Time, loc)
	src := api.CleanText(strings.TrimSpace(e.Source), 16)
	if src == "" {
		src = api.LogSourceHolder
	}
	lvl := api.CleanText(strings.ToLower(strings.TrimSpace(e.Level)), 8)
	if lvl == "" {
		lvl = "-"
	}
	msg := api.CleanText(strings.TrimSpace(e.Message), 512)
	fields := formatSessionLogFields(e.Fields)
	body := msg
	if fields != "" {
		if body != "" {
			body += "  " + fields
		} else {
			body = fields
		}
	}
	if body == "" {
		return fmt.Sprintf("%s  %-10s  %s", ts, src, lvl)
	}
	return fmt.Sprintf("%s  %-10s  %-5s  %s", ts, src, lvl, body)
}

func formatSessionLogFields(fields map[string]string) string {
	if len(fields) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(fields))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		ck := api.CleanText(strings.TrimSpace(k), 64)
		if ck == "" {
			continue
		}
		cv := api.CleanText(fields[k], 256)
		if strings.ContainsAny(cv, " \t=\"") || cv == "" {
			cv = strconv.Quote(cv)
		}
		parts = append(parts, ck+"="+cv)
	}
	return strings.Join(parts, " ")
}
