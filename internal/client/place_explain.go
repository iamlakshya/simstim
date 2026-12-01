package client

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
)

// PlaceDryRunJSON is the machine-readable output of `new auto --dry-run --json`.
type PlaceDryRunJSON struct {
	Need       api.Need             `json:"need"`
	Chosen     string               `json:"chosen,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	Candidates []PlaceCandidateJSON `json:"candidates"`
}

// PlaceCandidateJSON is one host row in `new auto --dry-run --json`.
type PlaceCandidateJSON struct {
	Host         string `json:"host"`
	Level        string `json:"level,omitempty"`
	RoomBytes    int64  `json:"room_bytes,omitempty"`
	RTTMs        int64  `json:"rtt_ms,omitempty"`
	Wake         string `json:"wake"`
	Verdict      string `json:"verdict"`
	Reason       string `json:"reason,omitempty"`
	Warning      string `json:"warning,omitempty"`
	ImageCached  bool   `json:"image_cached,omitempty"`
	NeedsRuntime bool   `json:"needs_runtime,omitempty"`
}

// Explain formats the dry-run placement table of isolation spec 14.2.5.
func Explain(ranked, rejected []Candidate, need api.Need) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Need: %s\n\n", formatNeedLine(need))

	all := make([]Candidate, 0, len(ranked)+len(rejected))
	all = append(all, ranked...)
	all = append(all, rejected...)

	type row struct {
		host, level, room, rtt, wake, verdict, why string
	}
	rows := make([]row, 0, len(all)+1)
	rows = append(rows, row{"Host", "Level", "Room", "RTT", "Wake", "Verdict", "Why"})
	for _, c := range all {
		lvl, room := formatCandidateFacts(c)
		rtt := "—"
		if c.Wake == WakeClassAwake && c.RTT > 0 {
			rtt = formatRTT(c.RTT)
		}
		wake := c.Wake
		if wake == "" {
			wake = WakeClassNone
		}
		rows = append(rows, row{
			host:    CleanLine(c.Host.Name),
			level:   lvl,
			room:    room,
			rtt:     rtt,
			wake:    wake,
			verdict: c.Verdict,
			why:     CleanLine(c.Reason),
		})
	}

	wHost, wLvl, wRoom, wRTT, wWake, wVerd := 4, 5, 4, 3, 4, 7
	for _, r := range rows {
		wHost = max(wHost, utf8.RuneCountInString(r.host))
		wLvl = max(wLvl, utf8.RuneCountInString(r.level))
		wRoom = max(wRoom, utf8.RuneCountInString(r.room))
		wRTT = max(wRTT, utf8.RuneCountInString(r.rtt))
		wWake = max(wWake, utf8.RuneCountInString(r.wake))
		wVerd = max(wVerd, utf8.RuneCountInString(r.verdict))
	}
	for _, r := range rows {
		fmt.Fprintf(&b, "  %s  %s  %s  %s  %s  %s  %s\n",
			padRightRunes(r.host, wHost),
			padRightRunes(r.level, wLvl),
			padLeftRunes(r.room, wRoom),
			padLeftRunes(r.rtt, wRTT),
			padRightRunes(r.wake, wWake),
			padRightRunes(r.verdict, wVerd),
			r.why,
		)
	}
	b.WriteByte('\n')
	if len(ranked) > 0 {
		fmt.Fprintf(&b, "Would start on %s. Nothing was started.\n", CleanLine(ranked[0].Host.Name))
	} else {
		b.WriteString("No host in the pool can take this sandbox. Nothing was started.\n")
	}
	return b.String()
}

func candidateDisplayRoom(c Candidate) int64 {
	if c.EffectiveRoomKnown {
		return c.EffectiveRoom
	}
	if c.EffectiveRoom > 0 || c.Verdict != "skipped" {
		return c.EffectiveRoom
	}
	if c.Facts != nil {
		return c.Facts.Room
	}
	return 0
}

func formatCandidateFacts(c Candidate) (level, room string) {
	level, room = "—", "—"
	if c.Facts == nil {
		return level, room
	}
	if c.Facts.Level != "" {
		level = CleanLine(c.Facts.Level)
	}
	roomVal := candidateDisplayRoom(c)
	if c.Facts.MemTotal > 0 || c.EffectiveRoomKnown || roomVal > 0 {
		room = FormatGiBCompact(roomVal)
	}
	return level, room
}

// ExplainJSON builds the structured JSON representation for `new auto --dry-run --json`.
func ExplainJSON(ranked, rejected []Candidate, need api.Need) PlaceDryRunJSON {
	out := PlaceDryRunJSON{
		Need:       need,
		Candidates: make([]PlaceCandidateJSON, 0, len(ranked)+len(rejected)),
	}
	if len(ranked) > 0 {
		out.Chosen = ranked[0].Host.Name
		out.Reason = ranked[0].Reason
	}
	for _, c := range append(append([]Candidate(nil), ranked...), rejected...) {
		item := PlaceCandidateJSON{
			Host:         c.Host.Name,
			Wake:         c.Wake,
			Verdict:      c.Verdict,
			Reason:       c.Reason,
			Warning:      c.Warning,
			ImageCached:  c.ImageCached,
			NeedsRuntime: c.NeedsRuntime,
		}
		if item.Wake == "" {
			item.Wake = WakeClassNone
		}
		if c.Facts != nil {
			item.Level = c.Facts.Level
			item.RoomBytes = candidateDisplayRoom(c)
		}
		if c.Wake == WakeClassAwake && c.RTT > 0 {
			item.RTTMs = c.RTT.Milliseconds()
		}
		out.Candidates = append(out.Candidates, item)
	}
	return out
}

func formatNeedLine(need api.Need) string {
	var parts []string
	if need.Memory > 0 {
		parts = append(parts, FormatGiBCompact(need.Memory))
	}
	if need.CPUs > 0 {
		unit := "CPUs"
		if need.CPUs == 1 {
			unit = "CPU"
		}
		parts = append(parts, fmt.Sprintf("%d %s", need.CPUs, unit))
	}
	lvl := need.MinLevel
	if lvl == "" {
		lvl = api.LevelMicroVM
	}
	parts = append(parts, lvl)
	if need.Arch != "" {
		parts = append(parts, need.Arch)
	}
	if need.Image != "" {
		parts = append(parts, shortImageLabel(need.Image))
	}
	return strings.Join(parts, ", ")
}

func shortImageLabel(ref string) string {
	ref = strings.TrimSpace(ref)
	if before, after, ok := strings.Cut(ref, "@sha256:"); ok {
		if len(after) > 8 {
			after = after[:8]
		}
		return before + "@" + after
	}
	if after, ok := strings.CutPrefix(ref, "sha256:"); ok && len(after) > 8 {
		return "sha256:" + after[:8]
	}
	return ref
}

// FormatGiBCompact formats bytes cleanly as GiB (e.g. "4 GiB", "53.3 GiB") or MiB below 1 GiB.
func FormatGiBCompact(n int64) string {
	const gib = 1 << 30
	const mib = 1 << 20
	if n < gib && n > 0 {
		return fmt.Sprintf("%d MiB", n/mib)
	}
	if n%gib == 0 {
		return fmt.Sprintf("%d GiB", n/gib)
	}
	return fmt.Sprintf("%.1f GiB", float64(n)/float64(gib))
}

func formatRTT(d time.Duration) string {
	ms := d.Milliseconds()
	if ms < 1 {
		return "<1ms"
	}
	return strconv.FormatInt(ms, 10) + "ms"
}

func chosenReason(c Candidate, prefer map[string]int, pack bool) string {
	var parts []string
	switch c.Wake {
	case WakeClassAwake:
		parts = append(parts, "awake")
	case WakeClassFree:
		parts = append(parts, "free wake")
	case WakeClassPaid:
		parts = append(parts, "paid wake")
	}
	if _, ok := prefer[c.Host.Name]; ok {
		parts = append(parts, "preferred")
	}
	if c.ImageCached {
		parts = append(parts, "image cached")
	}
	if isNearRTT(c) {
		parts = append(parts, "near")
	}
	if pack {
		parts = append(parts, "tightest fit")
	} else {
		parts = append(parts, "most room")
	}
	return strings.Join(parts, ", ")
}

func runnerUpReason(win, c Candidate, prefer map[string]int, pack bool, passCount int, recentCounts map[string]int, recentTotal int) string {
	if wakeRank(c.Wake) > wakeRank(win.Wake) {
		if c.Wake == WakeClassFree {
			return "stopped (free wake)"
		}
		return "stopped (paid wake)"
	}
	if c.Penalty > win.Penalty {
		if c.Facts != nil && c.Facts.OnBattery {
			return "on battery"
		}
		if c.Facts != nil && (c.Facts.PressureMem >= pressureMemThreshold || c.Facts.PressureCPU >= pressureCPUThreshold) {
			return "under pressure"
		}
		if passCount > 1 && recentTotal >= 4 && recentCounts[c.Host.Name]*2 > recentTotal {
			return "recent share"
		}
	}
	if prefIndex(prefer, c.Host.Name) > prefIndex(prefer, win.Host.Name) {
		return "lower preference"
	}
	if win.ImageCached && !c.ImageCached {
		return "image not cached"
	}
	if isNearRTT(win) && !isNearRTT(c) {
		return "higher round trip"
	}
	if c.EffectiveRoom != win.EffectiveRoom {
		if pack {
			return "more room"
		}
		return "less room"
	}
	if c.EffectiveSandboxes > win.EffectiveSandboxes {
		return "more sandboxes"
	}
	return "tie-break"
}

func padRightRunes(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func padLeftRunes(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return strings.Repeat(" ", width-n) + s
}
