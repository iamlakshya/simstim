package render

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestFormatLogTime(t *testing.T) {
	if got := FormatLogTime("", time.UTC); got != "--:--:--" {
		t.Errorf("empty time = %q, want --:--:--", got)
	}
	if got := FormatLogTime("not-a-time", time.UTC); got != "--:--:--" {
		t.Errorf("invalid time = %q, want --:--:--", got)
	}
	if got := FormatLogTime("2026-11-29T10:15:30Z", nil); got != "10:15:30" {
		t.Errorf("nil loc time = %q, want 10:15:30", got)
	}
	plusTwo := time.FixedZone("UTC+2", 2*3600)
	if got := FormatLogTime("2026-11-29T10:15:30Z", plusTwo); got != "12:15:30" {
		t.Errorf("UTC+2 time = %q, want 12:15:30", got)
	}
}

func TestFormatSessionLogLineCleansHostileBytes(t *testing.T) {
	line := FormatSessionLogLine(api.SessionLogEntry{
		Time:    "2026-11-29T10:15:30Z",
		Source:  api.LogSourceSupervisor,
		Level:   "ERROR",
		Message: "boot failed\x1b[31m\u202e\x07",
		Fields:  map[string]string{"err": "kernel panic\x1b]0;pwn\x07", "wall": "microvm"},
	}, time.UTC)

	for _, bad := range []string{"\x1b", "\u202e", "\x07"} {
		if strings.Contains(line, bad) {
			t.Errorf("FormatSessionLogLine leaked control char %q: %q", bad, line)
		}
	}

	clean := FormatSessionLogLine(api.SessionLogEntry{
		Time:    "2026-11-29T10:15:30Z",
		Source:  api.LogSourceSupervisor,
		Level:   "ERROR",
		Message: "boot failed",
		Fields:  map[string]string{"err": "kernel panic", "wall": "microvm"},
	}, time.UTC)
	want := `10:15:30  supervisor  error  boot failed  err="kernel panic" wall=microvm`
	if clean != want {
		t.Errorf("line = %q, want %q", clean, want)
	}

	plain := FormatSessionLogLine(api.SessionLogEntry{
		Source:  api.LogSourceSetup,
		Message: "npm install done",
	}, time.UTC)
	if plain != "--:--:--  setup       -      npm install done" {
		t.Errorf("plain line = %q", plain)
	}
}

func TestFormatBytes(t *testing.T) {
	const kib, mib, gib = int64(1 << 10), int64(1 << 20), int64(1 << 30)
	for _, tc := range []struct {
		in   int64
		want string
	}{
		{-100, "0 B"},
		{0, "0 B"},
		{1, "1 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{kib, "1 KiB"},
		{14 * kib, "14 KiB"},
		{mib, "1 MiB"},
		{612 * mib, "612 MiB"},
		{gib, "1 GiB"},
		{2254857830, "2.1 GiB"},
		{8 * gib, "8 GiB"},
	} {
		if got := FormatBytes(tc.in); got != tc.want {
			t.Errorf("FormatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatMemoryUsageAndCPUPercent(t *testing.T) {
	const mib, gib = int64(1 << 20), int64(1 << 30)
	for _, tc := range []struct {
		cur, max int64
		want     string
	}{
		{0, 0, ""},
		{0, 4 * gib, ""},
		{612 * mib, 0, "612 MiB"},
		{2254857830, 3113851290, "2.1 of 2.9 GiB"},
		{6549825126, 8 * gib, "6.1 of 8 GiB"},
		{942 * mib, 3113851290, "942 MiB of 2.9 GiB"},
		{250 * mib, 512 * mib, "250 of 512 MiB"},
		{512 << 10, 0, "512 KiB"},
		{512, 0, "512 B"},
		{512, 1024, "512 B of 1 KiB"},
		{512, 768, "512 of 768 B"},
	} {
		if got := FormatMemoryUsage(tc.cur, tc.max); got != tc.want {
			t.Errorf("FormatMemoryUsage(%d, %d) = %q, want %q", tc.cur, tc.max, got, tc.want)
		}
	}

	ptr := func(v float64) *float64 { return &v }
	for _, tc := range []struct {
		in   *float64
		want string
	}{
		{nil, ""},
		{ptr(-1), ""},
		{ptr(math.NaN()), ""},
		{ptr(math.Inf(1)), ""},
		{ptr(0), "0%"},
		{ptr(40.0), "40%"},
		{ptr(39.6), "40%"},
		{ptr(142.3), "142%"},
	} {
		if got := FormatCPUPercent(tc.in); got != tc.want {
			t.Errorf("FormatCPUPercent(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
