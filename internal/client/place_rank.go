package client

import (
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	pressureMemThreshold = 10
	pressureCPUThreshold = 50
)

// Rank orders candidates that passed Filter using the fixed 9-rule order of
// isolation spec 14.10.5 and fills Verdict and Reason on each entry.
func Rank(passed []Candidate, s Settings, need api.Need, recent []Placement, now time.Time) []Candidate {
	if len(passed) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	out := make([]Candidate, len(passed))
	copy(out, passed)

	preferRank := make(map[string]int, len(s.Placement.Prefer))
	for _, name := range s.Placement.Prefer {
		if _, dup := preferRank[name]; !dup {
			preferRank[name] = len(preferRank)
		}
	}
	recentCounts, recentTotal := recentWindowCounts(recent, now)

	for i := range out {
		img := out[i].Need.Image
		if img == "" {
			img = need.Image
		}
		out[i].ImageCached = hasCachedImage(out[i].Facts, img)
		out[i].Penalty = candidatePenalty(out[i], len(out), recentCounts[out[i].Host.Name], recentTotal)
	}

	pack := strings.EqualFold(strings.TrimSpace(s.Placement.Strategy), StrategyPack)

	sort.SliceStable(out, func(i, j int) bool {
		return compareCandidates(out[i], out[j], preferRank, pack)
	})

	for i := range out {
		if i == 0 {
			out[i].Verdict = "chosen"
			out[i].Reason = chosenReason(out[i], preferRank, pack)
		} else {
			out[i].Verdict = "fits"
			out[i].Reason = runnerUpReason(out[0], out[i], preferRank, pack, len(out), recentCounts, recentTotal)
		}
	}
	return out
}

func compareCandidates(a, b Candidate, preferRank map[string]int, pack bool) bool {
	if wa, wb := wakeRank(a.Wake), wakeRank(b.Wake); wa != wb {
		return wa < wb
	}
	if a.Penalty != b.Penalty {
		return a.Penalty < b.Penalty
	}
	if pa, pb := prefIndex(preferRank, a.Host.Name), prefIndex(preferRank, b.Host.Name); pa != pb {
		return pa < pb
	}
	if a.ImageCached != b.ImageCached {
		return a.ImageCached
	}
	if na, nb := isNearRTT(a), isNearRTT(b); na != nb {
		return na
	}
	if a.EffectiveRoom != b.EffectiveRoom {
		if pack {
			return a.EffectiveRoom < b.EffectiveRoom
		}
		return a.EffectiveRoom > b.EffectiveRoom
	}
	if a.EffectiveSandboxes != b.EffectiveSandboxes {
		return a.EffectiveSandboxes < b.EffectiveSandboxes
	}
	return a.Host.Name < b.Host.Name
}

func candidatePenalty(c Candidate, passCount, hostRecent, totalRecent int) int {
	p := 0
	if c.Facts != nil && (c.Facts.PressureMem >= pressureMemThreshold || c.Facts.PressureCPU >= pressureCPUThreshold || c.Facts.OnBattery) {
		p++
	}
	if passCount > 1 && totalRecent >= 4 && hostRecent*2 > totalRecent {
		p++
	}
	return p
}

func wakeRank(w string) int {
	switch w {
	case WakeClassAwake:
		return 0
	case WakeClassFree:
		return 1
	case WakeClassPaid:
		return 2
	default:
		return 3
	}
}

func prefIndex(m map[string]int, name string) int {
	if idx, ok := m[name]; ok {
		return idx
	}
	return len(m)
}

func isNearRTT(c Candidate) bool {
	return c.Wake == WakeClassAwake && c.RTT > 0 && c.RTT <= 10*time.Millisecond
}

func hasCachedImage(f *api.HostFacts, want string) bool {
	if f == nil || strings.TrimSpace(want) == "" {
		return false
	}
	norm := normalizeImageKey(want)
	for _, img := range f.Images {
		if normalizeImageKey(img) == norm {
			return true
		}
	}
	return false
}

func normalizeImageKey(s string) string {
	s = strings.TrimSpace(s)
	if _, after, ok := strings.Cut(s, "@"); ok {
		s = after
	}
	return strings.ToLower(strings.TrimPrefix(s, "sha256:"))
}

func levelOrder(lvl string) int {
	if rank := api.WallLevelRank(lvl); rank > 0 {
		return rank
	}
	return 0
}
