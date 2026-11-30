package client

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall"
)

// MaxAutoPlaceAttempts caps how many candidate hosts `new auto` tries after
// admission refusals before failing (isolation spec 14.10.5).
const MaxAutoPlaceAttempts = 3

// PlaceRequest holds all inputs for Filter, Rank and Place.
type PlaceRequest struct {
	Settings      Settings
	Need          api.Need
	MemoryPinned  bool  // CLI flag explicitly set memory, overriding [host.sandbox]
	CPUsPinned    bool  // CLI flag explicitly set CPUs, overriding [host.sandbox]
	ImagePinned   bool  // CLI flag explicitly set image, overriding [host.sandbox]
	ImageBytes    int64 // optional uncached image byte size for free-disk check
	Features      []string
	AllowShared   bool
	Secrets       []string
	AllowWake     bool
	Exclude       map[string]bool
	ExcludeReason map[string]string
	Now           time.Time
}

// Candidate is one host evaluated by placement (isolation spec 14.15).
type Candidate struct {
	Host               Host
	Facts              *api.HostFacts
	Need               api.Need // per-host need after host layer and floor
	RTT                time.Duration
	Wake               string // awake, free, paid or none
	Verdict            string // chosen, fits or skipped
	Reason             string
	Warning            string
	NeedsRuntime       bool
	ImageCached        bool
	EffectiveRoom      int64
	EffectiveSandboxes int
	Penalty            int
	DialErr            error
}

// SelectPool splits hosts into candidates that belong to the pool (and match
// static [host.place] features and mandatory rules) and hosts excluded before
// contacting any remote machine (isolation spec 14.10.5 rule 2).
func SelectPool(hosts []Host, req PlaceRequest) (pool []Host, excluded []Candidate) {
	for _, h := range hosts {
		if ok, reason := h.InPool(req.AllowShared); !ok {
			excluded = append(excluded, Candidate{Host: h, Wake: wakeClassStatic(h), Verdict: "skipped", Reason: reason})
			continue
		}
		if reason := checkHostPlaceFeatures(h, req.Features); reason != "" {
			excluded = append(excluded, Candidate{Host: h, Wake: wakeClassStatic(h), Verdict: "skipped", Reason: reason})
			continue
		}
		pool = append(pool, h)
	}
	return pool, excluded
}

func wakeClassStatic(h Host) string {
	if c := h.WakeCost(); c != "" {
		return c
	}
	return WakeClassNone
}

func checkHostPlaceFeatures(h Host, want []string) string {
	var have, mandatory []string
	if h.Place != nil {
		have = h.Place.Features
		mandatory = h.Place.Mandatory
	}
	for _, f := range want {
		if !slices.Contains(have, f) {
			return "missing feature " + f
		}
	}
	for _, m := range mandatory {
		if !slices.Contains(want, m) {
			return "requires --need " + m
		}
	}
	return ""
}

// BuildCandidates converts fetched facts for pool hosts into Candidate entries.
func BuildCandidates(pool []Host, fetched map[string]FactsResult) []Candidate {
	out := make([]Candidate, 0, len(pool))
	for _, h := range pool {
		fr, ok := fetched[h.Name]
		c := Candidate{Host: h, Wake: WakeClassNone}
		if !ok {
			c.Reason = "no facts"
			out = append(out, c)
			continue
		}
		c.Facts = fr.Facts
		c.RTT = fr.RTT
		c.DialErr = fr.Err
		switch {
		case fr.Awake && fr.Facts != nil:
			c.Wake = WakeClassAwake
		case fr.Stopped && h.CanWake():
			c.Wake = h.WakeCost()
		default:
			c.Wake = WakeClassNone
			if fr.Err != nil {
				c.Reason = factsErrorReasonForHost(h.Name, fr.Err)
			}
		}
		out = append(out, c)
	}
	return out
}

// effectiveCandidateNeed computes the per-host need from base and h's host
// layer and wall floor (isolation spec 14.10.5 step 1, 8.2).
func effectiveCandidateNeed(h Host, base api.Need, req PlaceRequest) api.Need {
	out := base
	if h.Sandbox != nil {
		if sizes, err := ResolveSandboxSizes(req.Settings, h); err == nil {
			if !req.MemoryPinned && strings.TrimSpace(h.Sandbox.Memory) != "" && sizes.Memory > 0 {
				out.Memory = sizes.Memory
			}
			if !req.CPUsPinned && h.Sandbox.CPUs > 0 {
				out.CPUs = sizes.CPUs
			}
			if strings.TrimSpace(h.Sandbox.DiskMax) != "" && sizes.DiskMax > 0 {
				out.Disk = sizes.DiskMax
			}
		}
		if !req.ImagePinned && strings.TrimSpace(h.Sandbox.Image) != "" {
			out.Image = strings.TrimSpace(h.Sandbox.Image)
		}
	}
	if floor := strings.ToLower(strings.TrimSpace(h.WallFloor)); floor != "" {
		baseMin := strings.ToLower(strings.TrimSpace(out.MinLevel))
		if baseMin == "" {
			baseMin = api.LevelMicroVM
		}
		if levelOrder(floor) > levelOrder(baseMin) {
			out.MinLevel = floor
		}
	}
	return out
}

// Filter drops hosts that cannot or may not take need, with a reason on each
// rejected candidate (isolation spec 14.10.5 rule 4).
func Filter(cands []Candidate, need api.Need, req PlaceRequest, recent []Placement) (ok, rejected []Candidate) {
	now := req.Now
	if now.IsZero() {
		now = placeNow()
	}
	inFlightMem, inFlightCount := inFlightByHost(recent, now)
	wakeOff := strings.EqualFold(strings.TrimSpace(req.Settings.Placement.Wake), WakeNever) && !req.AllowWake

	for _, c := range cands {
		hostNeed := effectiveCandidateNeed(c.Host, need, req)
		c.Need = hostNeed
		if req.Exclude[c.Host.Name] {
			if r := strings.TrimSpace(req.ExcludeReason[c.Host.Name]); r != "" {
				c.Reason = r
			}
			if c.Reason == "" {
				c.Reason = "refused earlier attempt"
			}
			c.Verdict = "skipped"
			rejected = append(rejected, c)
			continue
		}
		if reason, warn, needsRT := filterOne(&c, hostNeed, req, wakeOff, inFlightMem[c.Host.Name], inFlightCount[c.Host.Name]); reason != "" {
			c.Verdict = "skipped"
			c.Reason = reason
			c.Warning = warn
			rejected = append(rejected, c)
			continue
		} else {
			c.NeedsRuntime = needsRT
		}
		c.Verdict = "fits"
		ok = append(ok, c)
	}
	return ok, rejected
}

func filterOne(c *Candidate, need api.Need, req PlaceRequest, wakeOff bool, inflightMem int64, inflightCnt int) (reason, warn string, needsRT bool) {
	if r, w := filterCandidateAccess(c, req, wakeOff); r != "" {
		return r, w, false
	}
	if r, rt := filterCandidateWall(c, need); r != "" {
		return r, "", false
	} else {
		needsRT = rt
	}
	if need.Image != "" {
		if _, _, err := ResolvePinnedImageForHost(need.Image, c.Host.Name); err != nil {
			var ue *UserError
			if errors.As(err, &ue) && ue.Code == "image_elsewhere" {
				return ue.Msg, "", false
			}
		}
	}
	c.ImageCached = hasCachedImage(c.Facts, need.Image)
	if r := filterCandidateCapacity(c, need, req.ImageBytes, inflightMem, inflightCnt); r != "" {
		return r, "", false
	}
	return "", "", needsRT
}

func filterCandidateAccess(c *Candidate, req PlaceRequest, wakeOff bool) (reason, warn string) {
	if inPool, poolReason := c.Host.InPool(req.AllowShared); !inPool {
		return poolReason, ""
	}
	if featReason := checkHostPlaceFeatures(c.Host, req.Features); featReason != "" {
		return featReason, ""
	}
	if secretNames := SecretNames(c.Host, req.Secrets); len(secretNames) > 0 {
		if err := CheckSecretGrant(req.Settings, c.Host, secretNames); err != nil {
			var untrusted *UntrustedSecretError
			if errors.As(err, &untrusted) {
				return "untrusted for requested secrets", ""
			}
			return "secret not allowed on host", ""
		}
	}
	if c.Wake == "" {
		c.Wake = WakeClassNone
	}
	if c.Wake == WakeClassNone {
		return offlineCandidateReason(c), ""
	}
	if c.Wake != WakeClassAwake && wakeOff {
		return "stopped (waking is off)", ""
	}
	if c.Facts == nil {
		if c.Wake != WakeClassAwake {
			return "stopped, no cached facts", ""
		}
		return "no facts", ""
	}
	if mismatch, w := checkPreparedDrift(c.Host, *c.Facts); mismatch != "" {
		return mismatch, w
	}
	if c.Facts.Draining != "" {
		return fmt.Sprintf("draining (%s)", c.Facts.Draining), ""
	}
	return "", ""
}

func offlineCandidateReason(c *Candidate) string {
	if c.Reason != "" {
		return c.Reason
	}
	if c.DialErr != nil {
		return factsErrorReasonForHost(c.Host.Name, c.DialErr)
	}
	return "offline"
}

func filterCandidateWall(c *Candidate, need api.Need) (reason string, needsRT bool) {
	minLvl := strings.ToLower(strings.TrimSpace(need.MinLevel))
	if minLvl == "" {
		minLvl = api.LevelMicroVM
	}
	for _, h := range c.Facts.Health {
		if !api.HealthBlocksLevel(h, minLvl) {
			continue
		}
		if strings.EqualFold(h.ID, "runtime-missing") && !IsSharedHost(c.Host) {
			needsRT = true
			continue
		}
		if h.Text != "" {
			return h.Text, false
		}
		return h.ID, false
	}
	if need.Arch != "" && c.Facts.Arch != "" && !strings.EqualFold(c.Facts.Arch, need.Arch) {
		return fmt.Sprintf("arch is %s, need %s", c.Facts.Arch, need.Arch), false
	}
	hostLvl := strings.ToLower(strings.TrimSpace(c.Facts.Level))
	if levelOrder(hostLvl) < levelOrder(minLvl) && (!needsRT || minLvl != api.LevelMicroVM) {
		if hostLvl == "" {
			hostLvl = api.LevelNone
		}
		return fmt.Sprintf("only %s, need %s", hostLvl, minLvl), false
	}
	return "", needsRT
}

func filterCandidateCapacity(c *Candidate, need api.Need, imageBytes, inflightMem int64, inflightCnt int) string {
	// Spec 14.10.5 step 3: a stopped machine host passes the room check from
	// its last cached facts and is filtered again with live facts after wake.
	if c.Wake != WakeClassAwake {
		c.EffectiveRoom = c.Facts.Room
		c.EffectiveSandboxes = c.Facts.Sandboxes
		return ""
	}
	c.EffectiveRoom = max(c.Facts.Room-inflightMem, 0)
	c.EffectiveSandboxes = c.Facts.Sandboxes + inflightCnt
	if need.Memory > 0 && c.EffectiveRoom < need.Memory {
		return fmt.Sprintf("only %s free, need %s", FormatGiBCompact(c.EffectiveRoom), FormatGiBCompact(need.Memory))
	}
	diskNeed := need.Disk
	if !c.ImageCached && imageBytes > 0 {
		diskNeed += imageBytes
	}
	if diskNeed > 0 && c.Facts.DiskFree < diskNeed {
		return fmt.Sprintf("only %s disk free, need %s", FormatGiBCompact(c.Facts.DiskFree), FormatGiBCompact(diskNeed))
	}
	if c.Host.Place != nil && c.Host.Place.MaxSandboxes > 0 && c.EffectiveSandboxes >= c.Host.Place.MaxSandboxes {
		return fmt.Sprintf("at max_sandboxes (%d/%d)", c.EffectiveSandboxes, c.Host.Place.MaxSandboxes)
	}
	return ""
}

// checkPreparedDrift checks whether live facts disagree with [host.prepared]:
// mem_total off by >1%, different arch, or a level stronger than prepared
// (isolation spec 14.10.5 rule 4, 14.14).
func checkPreparedDrift(h Host, f api.HostFacts) (reason, warning string) {
	p := h.Prepared
	if p == nil {
		return "", ""
	}
	if p.Arch != "" && f.Arch != "" && !strings.EqualFold(p.Arch, f.Arch) {
		w := fmt.Sprintf("%s reports arch %s, but had %s at prepare, so auto placement skips it", h.Name, f.Arch, p.Arch)
		return "arch differs from prepared", w
	}
	if p.MemTotal > 0 && f.MemTotal > 0 {
		diff := f.MemTotal - p.MemTotal
		if diff < 0 {
			diff = -diff
		}
		if diff*100 > p.MemTotal {
			w := fmt.Sprintf("%s reports %s of memory, but had %s at prepare, so auto placement skips it",
				h.Name, FormatGiBCompact(f.MemTotal), FormatGiBCompact(p.MemTotal))
			return "memory differs from prepared", w
		}
	}
	if p.Level != "" && f.Level != "" && levelOrder(f.Level) > levelOrder(p.Level) {
		w := fmt.Sprintf("%s reports level %s, stronger than %s at prepare, so auto placement skips it", h.Name, f.Level, p.Level)
		return "level stronger than prepared", w
	}
	return "", ""
}

// Rank orders candidates that passed Filter using the fixed 9-rule order of
// isolation spec 14.10.5 and fills Verdict and Reason on each entry.
func Rank(passed []Candidate, s Settings, need api.Need, recent []Placement, now time.Time) []Candidate {
	if len(passed) == 0 {
		return nil
	}
	if now.IsZero() {
		now = placeNow()
	}
	out := make([]Candidate, len(passed))
	copy(out, passed)

	preferRank := make(map[string]int, len(s.Placement.Prefer))
	for i, name := range s.Placement.Prefer {
		if _, dup := preferRank[name]; !dup {
			preferRank[name] = i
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
	if c.Facts != nil && (c.Facts.PressureMem >= 10 || c.Facts.PressureCPU >= 50 || c.Facts.OnBattery) {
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
	if parsed, err := wall.ParseLevel(strings.ToLower(strings.TrimSpace(lvl))); err == nil {
		return int(parsed)
	}
	return 0
}
