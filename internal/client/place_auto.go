package client

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// MaxAutoPlaceAttempts caps how many candidate hosts `new auto` tries after
// admission refusals before failing (isolation spec 14.10.5).
const MaxAutoPlaceAttempts = 3

const (
	rejectWakeOff   = "wake_off"
	rejectNoRoom    = "no_room"
	rejectBadConfig = "bad_config"
	rejectImage     = "image"
)

// PlaceRequest holds all inputs for Filter, Rank and Place.
type PlaceRequest struct {
	Store         *Store
	Settings      Settings
	Agent         string
	Need          api.Need
	MemoryPinned  bool  // CLI flag explicitly set memory, overriding [host.sandbox]
	MemoryAuto    bool  // memory was unset or "auto", so per-host session ceiling caps the default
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
	RejectCode         string // structured rejection category for noPoolHostError
	Warning            string
	NeedsRuntime       bool
	ImageCached        bool
	EffectiveRoom      int64
	EffectiveRoomKnown bool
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

// effectiveCandidateNeed computes the per-host need from base and c's host
// layer, wall floor and session ceiling (isolation spec 14.10.5 step 1, 8.2,
// decision 0042).
func effectiveCandidateNeed(c Candidate, base api.Need, req PlaceRequest) (api.Need, error) {
	h := c.Host
	out := base
	memAuto := req.MemoryAuto
	if h.Sandbox != nil {
		sizes, err := ResolveSandboxSizes(req.Settings, h)
		if err != nil {
			return out, err
		}
		if !req.MemoryPinned && strings.TrimSpace(h.Sandbox.Memory) != "" {
			mem, hostAuto, _, _, merr := effectivePlaceNeedFromSizesWithAuto(req.Settings, sizes, req.Agent, 0, false, 0, false)
			if merr != nil {
				return out, merr
			}
			out.Memory = mem
			memAuto = hostAuto
		}
		if !req.CPUsPinned && h.Sandbox.CPUs > 0 {
			out.CPUs = sizes.CPUs
		}
		if strings.TrimSpace(h.Sandbox.DiskMax) != "" && sizes.DiskMax > 0 {
			out.Disk = sizes.DiskMax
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
	if memAuto && out.Memory > 0 && c.Facts != nil && c.Facts.MemForSessions > 0 {
		wallLevel := strings.ToLower(strings.TrimSpace(c.Facts.Level))
		if levelOrder(out.MinLevel) > levelOrder(wallLevel) {
			wallLevel = strings.ToLower(strings.TrimSpace(out.MinLevel))
		}
		out.Memory = sandbox.DefaultWalledMemory(out.Memory, c.Facts.MemForSessions, wallLevel == api.LevelMicroVM)
	}
	return out, nil
}

func candidateErrorReason(err error) string {
	var ue *UserError
	if errors.As(err, &ue) && strings.TrimSpace(ue.Msg) != "" {
		return ue.Msg
	}
	return err.Error()
}

// Filter drops hosts that cannot or may not take need, with a reason on each
// rejected candidate (isolation spec 14.10.5 rule 4).
func Filter(cands []Candidate, need api.Need, req PlaceRequest, recent []Placement) (ok, rejected []Candidate) {
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	inFlightMem, inFlightCount := inFlightByHost(recent, now)
	wakeOff := strings.EqualFold(strings.TrimSpace(req.Settings.Placement.Wake), WakeNever) && !req.AllowWake

	for _, c := range cands {
		hostNeed, nerr := effectiveCandidateNeed(c, need, req)
		c.Need = hostNeed
		if nerr != nil {
			c.Verdict = "skipped"
			c.RejectCode = rejectBadConfig
			c.Reason = candidateErrorReason(nerr)
			rejected = append(rejected, c)
			continue
		}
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
		if _, _, err := req.Store.ResolvePinnedImageForHost(need.Image, c.Host.Name); err != nil {
			c.RejectCode = rejectImage
			return candidateErrorReason(err), "", false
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
		c.RejectCode = rejectWakeOff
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
	missingRTLevel := ""
	for _, h := range c.Facts.Health {
		if !api.HealthBlocksLevel(h, minLvl) {
			continue
		}
		if strings.EqualFold(h.ID, "runtime-missing") && !IsSharedHost(c.Host) {
			needsRT = true
			rtLvl := strings.ToLower(strings.TrimSpace(h.Level))
			if rtLvl == "" {
				rtLvl = api.LevelMicroVM
			}
			if levelOrder(rtLvl) > levelOrder(missingRTLevel) {
				missingRTLevel = rtLvl
			}
			continue
		}
		if h.Text != "" {
			return h.Text, false
		}
		return h.ID, false
	}
	if need.Arch != "" {
		hostArch := strings.TrimSpace(c.Facts.Arch)
		if hostArch == "" {
			return "arch unknown, need " + need.Arch, false
		}
		if !strings.EqualFold(hostArch, need.Arch) {
			return fmt.Sprintf("arch is %s, need %s", hostArch, need.Arch), false
		}
	}
	hostLvl := strings.ToLower(strings.TrimSpace(c.Facts.Level))
	if levelOrder(hostLvl) < levelOrder(minLvl) && (!needsRT || levelOrder(missingRTLevel) < levelOrder(minLvl)) {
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
		c.EffectiveRoomKnown = true
		c.EffectiveSandboxes = c.Facts.Sandboxes
		return ""
	}
	c.EffectiveRoom = max(c.Facts.Room-inflightMem, 0)
	c.EffectiveRoomKnown = true
	c.EffectiveSandboxes = c.Facts.Sandboxes + inflightCnt
	if need.Memory > 0 && c.EffectiveRoom < need.Memory {
		c.RejectCode = rejectNoRoom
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
		if diff > math.MaxInt64/100 || diff*100 > p.MemTotal {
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
