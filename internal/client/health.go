package client

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
)

const hostClockSkewLimit = 5 * time.Minute

// HostHealthInput holds the host-reported and laptop-side data used to build a
// host's complete health report (isolation spec 14.11.1).
type HostHealthInput struct {
	Host            Host
	Info            *HostInfo
	Probe           *api.CapProbe
	RuntimeStatus   *api.RuntimeStatusResult
	Sessions        []Session
	SessionsUnknown bool
	RuntimeUnknown  bool
	Manifest        api.RuntimeManifest
	Now             time.Time
	// InfoObservedAt is the local timestamp captured alongside Info. When set,
	// clock skew compares Info.HostTime against InfoObservedAt rather than Now
	// so re-evaluating an earlier doctor snapshot does not report snapshot age
	// as clock drift.
	InfoObservedAt time.Time
	MacBattery     bool
	MacSleepOn     bool
}

// EvaluateHostHealth merges host-reported health items with laptop-side checks
// (level-drift, runtime-missing, runtime-eol, advisory, clock, mac-on-battery,
// mac-sleep-on) and returns them sorted by severity then ID.
func EvaluateHostHealth(in HostHealthInput) []api.Health {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	manifest := in.Manifest
	if len(manifest.Items) == 0 && manifest.Runtime == "" && len(manifest.Advisories) == 0 {
		manifest = DefaultRuntimeManifest()
	}

	byID := map[string]api.Health{}
	set := func(h api.Health) {
		h.ID = CleanLine(h.ID)
		h.Severity = CleanLine(h.Severity)
		h.Text = CleanLine(h.Text)
		h.Try = CleanLine(strings.ReplaceAll(h.Try, "<host>", ShellQuote(in.Host.Name)))
		h.Level = CleanLine(h.Level)
		if h.ID == "" {
			return
		}
		byID[h.ID] = h
	}

	mergeHostInfoHealth(in.Host.Name, in.Info, byID, set)

	if h, ok := evalLevelDriftHealth(in.Host, in.Info, in.Probe); ok {
		set(h)
	}
	if !in.RuntimeUnknown {
		if h, ok, authoritative := evalRuntimeMissingHealth(in.Host, in.Info, in.Probe, in.RuntimeStatus, manifest); ok {
			set(h)
		} else if authoritative {
			delete(byID, "runtime-missing")
		}
	}
	// Evaluate runtime-eol against the client's release manifest so an updated
	// laptop manifest wins over an older host binary's compiled-in pin table.
	if h, ok := evalClientRuntimeEOLHealth(in.Host.Name, manifest, now); ok {
		set(h)
	} else {
		delete(byID, "runtime-eol")
	}
	if !in.SessionsUnknown {
		if h, ok := evalAdvisoryHealth(in.Sessions, AdvisoriesFromManifest(manifest)); ok {
			set(h)
		} else {
			delete(byID, "advisory")
		}
	}
	clockNow := in.InfoObservedAt
	if clockNow.IsZero() {
		clockNow = now
	}
	if h, ok := evalClockHealth(in.Info, clockNow); ok {
		set(h)
	} else {
		delete(byID, "clock")
	}
	evalMacHostHealth(in, set)

	out := make([]api.Health, 0, len(byID))
	for _, h := range byID {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := api.HealthSeverityRank(out[i].Severity), api.HealthSeverityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func mergeHostInfoHealth(hostName string, info *HostInfo, byID map[string]api.Health, set func(api.Health)) {
	if info == nil {
		return
	}
	for _, h := range info.Health {
		set(h)
	}
	if info.Drain == nil || !info.Drain.Draining {
		return
	}
	if _, ok := byID["drain"]; ok {
		return
	}
	set(api.Health{
		ID:       "drain",
		Severity: api.HealthBlocksNew,
		Text:     fmt.Sprintf("draining (%s)", api.CleanText(info.Drain.Reason, 200)),
		Try:      brand.Name + " host set " + ShellQuote(hostName) + " drain=off",
	})
}

func evalMacHostHealth(in HostHealthInput, set func(api.Health)) {
	if in.MacBattery {
		set(api.Health{
			ID:       "mac-on-battery",
			Severity: api.HealthWarn,
			Text:     "Mac host is running on battery power",
			Try:      "plug in the Mac host to keep sessions online",
		})
	}
	if in.MacSleepOn {
		set(api.Health{
			ID:       "mac-sleep-on",
			Severity: api.HealthWarn,
			Text:     "Mac host sleep is enabled; sessions pause if the Mac sleeps",
			Try:      "disable sleep on the Mac host (for example: sudo pmset -a sleep 0 disablesleep 1)",
		})
	}
}

func evalLevelDriftHealth(h Host, info *HostInfo, probe *api.CapProbe) (api.Health, bool) {
	expectedRaw := ""
	if h.Prepared != nil && strings.TrimSpace(h.Prepared.Level) != "" {
		expectedRaw = strings.TrimSpace(h.Prepared.Level)
	} else if strings.TrimSpace(h.WallFloor) != "" {
		expectedRaw = strings.TrimSpace(h.WallFloor)
	}
	expected, expRank, err := api.ParseWallLevel(expectedRaw)
	if err != nil || expRank <= 0 {
		return api.Health{}, false
	}
	liveRaw := liveWallLevelForHealth(info, probe)
	if liveRaw == "" {
		return api.Health{}, false
	}
	live, liveRank, err := api.ParseWallLevel(liveRaw)
	if err != nil || liveRank >= expRank {
		return api.Health{}, false
	}
	return api.Health{
		ID:       "level-drift",
		Severity: api.HealthBlocksNew,
		Level:    expected,
		Text:     fmt.Sprintf("wall level dropped from %s to %s", expected, live),
		Try:      brand.Name + " host doctor " + ShellQuote(h.Name),
	}, true
}

func liveWallLevelForHealth(info *HostInfo, probe *api.CapProbe) string {
	if probe != nil {
		now, _ := api.LevelsFor(*probe, api.RuntimeStatus{})
		return now
	}
	if info == nil {
		return ""
	}
	if info.Sandbox != nil {
		now, _ := api.LevelsFor(*info.Sandbox, api.RuntimeStatus{})
		return now
	}
	if len(info.Walls) == 0 {
		return ""
	}
	best, bestRank := api.LevelNone, 0
	for _, wp := range info.Walls {
		if !wp.OK {
			continue
		}
		if lvl, rank, err := api.ParseWallLevel(wp.Level); err == nil && rank > bestRank {
			best, bestRank = lvl, rank
		}
	}
	return best
}

func evalRuntimeMissingHealth(h Host, info *HostInfo, probe *api.CapProbe, rt *api.RuntimeStatusResult, manifest api.RuntimeManifest) (row api.Health, found, authoritative bool) {
	arch := hostArchForHealth(h, info, probe)
	items := manifest.ItemsForArch(arch)
	if rt != nil && len(items) > 0 {
		var missing []string
		level := api.LevelMicroVM
		hasMicroVM := false
		for _, it := range items {
			sha := strings.ToLower(strings.TrimSpace(it.SHA256))
			if sz, ok := rt.Files[sha]; ok && sz == it.Size {
				continue
			}
			missing = append(missing, it.Name)
			if it.Kind == supply.KindVMM || it.Kind == supply.KindKernel {
				hasMicroVM = true
			}
		}
		if len(missing) > 0 {
			if !hasMicroVM {
				level = api.LevelGVisor
			}
			return api.Health{
				ID:       "runtime-missing",
				Severity: api.HealthBlocksNew,
				Level:    level,
				Text:     fmt.Sprintf("missing %d runtime file%s (%s)", len(missing), pluralS(len(missing)), strings.Join(missing, ", ")),
				Try:      brand.Name + " host upgrade " + ShellQuote(h.Name),
			}, true, true
		}
		return api.Health{}, false, true
	}

	var walls []api.WallProbe
	switch {
	case probe != nil:
		walls = probe.Walls
	case info != nil && info.Sandbox != nil:
		walls = info.Sandbox.Walls
	case info != nil:
		walls = info.Walls
	}
	probeHasHealthyMicroVM := false
	for _, wp := range walls {
		if wp.Level == api.LevelMicroVM && !wp.OK && strings.Contains(wp.Reason, "not installed in the artefact store") {
			return api.Health{
				ID:       "runtime-missing",
				Severity: api.HealthBlocksNew,
				Level:    api.LevelMicroVM,
				Text:     wp.Reason,
				Try:      brand.Name + " host upgrade " + ShellQuote(h.Name),
			}, true, true
		}
		if probe != nil && wp.Level == api.LevelMicroVM && wp.OK {
			probeHasHealthyMicroVM = true
		}
	}
	return api.Health{}, false, probeHasHealthyMicroVM
}

func hostArchForHealth(h Host, info *HostInfo, probe *api.CapProbe) string {
	if probe != nil && strings.TrimSpace(probe.Arch) != "" {
		return strings.TrimSpace(probe.Arch)
	}
	if info != nil && strings.TrimSpace(info.Arch) != "" {
		return strings.TrimSpace(info.Arch)
	}
	if h.Prepared != nil {
		return strings.TrimSpace(h.Prepared.Arch)
	}
	return ""
}

func evalClientRuntimeEOLHealth(hostName string, manifest api.RuntimeManifest, now time.Time) (api.Health, bool) {
	pins, err := runtimePinAgesForManifest(manifest)
	if err != nil {
		return api.Health{
			ID:       "runtime-eol",
			Severity: api.HealthWarn,
			Text:     err.Error(),
			Try:      "update " + brand.Name + " and run " + brand.Name + " host upgrade " + ShellQuote(hostName),
		}, true
	}
	var past []string
	for _, pin := range pins {
		detail, eolPast, ok := supply.FormatPinAge(pin, now)
		if ok && eolPast {
			past = append(past, detail)
		}
	}
	if len(past) == 0 {
		return api.Health{}, false
	}
	return api.Health{
		ID:       "runtime-eol",
		Severity: api.HealthWarn,
		Text:     strings.Join(past, "; "),
		Try:      "update " + brand.Name + " and run " + brand.Name + " host upgrade " + ShellQuote(hostName),
	}, true
}

func runtimePinAgesForManifest(rm api.RuntimeManifest) ([]supply.RuntimePinAge, error) {
	if len(rm.Items) == 0 {
		return supply.DefaultRuntimePins()
	}
	seen := map[string]bool{}
	var out []supply.RuntimePinAge
	for _, it := range rm.Items {
		if strings.TrimSpace(it.Released) == "" && strings.TrimSpace(it.EOL) == "" {
			continue
		}
		key := it.Kind + ":" + it.Name + ":" + it.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, supply.RuntimePinAge{
			Kind:     it.Kind,
			Name:     it.Name,
			Version:  it.Version,
			Released: it.Released,
			EOL:      it.EOL,
		})
	}
	if len(out) == 0 {
		return supply.DefaultRuntimePins()
	}
	return out, nil
}

func evalAdvisoryHealth(sessions []Session, advisories []supply.Advisory) (api.Health, bool) {
	if len(sessions) == 0 || len(advisories) == 0 {
		return api.Health{}, false
	}
	var exposed []string
	for _, s := range sessions {
		if advs := SessionAdvisoriesWith(s, advisories); len(advs) > 0 {
			name := CleanLine(s.Name)
			if name == "" {
				name = CleanLine(s.ID)
			}
			exposed = append(exposed, fmt.Sprintf("%s (%s)", name, AdvisoryIDs(advs)))
		}
	}
	if len(exposed) == 0 {
		return api.Health{}, false
	}
	sort.Strings(exposed)
	return api.Health{
		ID:       "advisory",
		Severity: api.HealthWarn,
		Text:     "running sessions exposed to known advisories: " + strings.Join(exposed, ", "),
		Try:      "end the exposed sessions when idle and start new ones",
	}, true
}

func evalClockHealth(info *HostInfo, now time.Time) (api.Health, bool) {
	if info == nil || info.HostTime.IsZero() {
		return api.Health{}, false
	}
	skew := now.Sub(info.HostTime)
	if skew < 0 {
		skew = -skew
	}
	if skew <= hostClockSkewLimit {
		return api.Health{}, false
	}
	return api.Health{
		ID:       "clock",
		Severity: api.HealthWarn,
		Text:     fmt.Sprintf("host clock differs from this computer by %s", skew.Round(time.Second)),
		Try:      "sync the host clock with timedatectl or NTP",
	}, true
}

// SessionRuntimeOutdated reports whether a running microvm or gvisor session
// uses an older runtime than this client's embedded release manifest
// (isolation spec 14.11.2).
func SessionRuntimeOutdated(s Session) bool {
	return SessionRuntimeOutdatedWith(s, DefaultRuntimeManifest())
}

// SessionRuntimeOutdatedWith reports whether running session s uses a strictly
// older runtime than manifest rm (isolation spec 14.11.2). A session started by
// a newer client (or an unaffected wall such as gVisor when only microVM pins
// changed) is never marked outdated.
func SessionRuntimeOutdatedWith(s Session, rm api.RuntimeManifest) bool {
	if Ended(s) || !api.IsWalled(s.Wall) {
		return false
	}
	lvl := strings.ToLower(strings.TrimSpace(s.Wall.Level))
	if lvl != api.LevelMicroVM && lvl != api.LevelGVisor {
		return false
	}
	outdated, compared := compareSessionWallComponents(lvl, s.Wall, rm.Items)
	if outdated {
		return true
	}
	if compared {
		return false
	}
	return isRuntimeLabelOlder(lvl, s.Wall.Runtime, rm.Runtime)
}

func compareSessionWallComponents(lvl string, w *api.WallInfo, items []api.RuntimeAsset) (outdated, compared bool) {
	for _, it := range items {
		want := strings.TrimSpace(it.Version)
		if want == "" {
			continue
		}
		got := sessionComponentVersion(lvl, w, it)
		if got == "" {
			continue
		}
		cmp, ok := supply.CompareVersions(got, want)
		if !ok {
			continue
		}
		compared = true
		if cmp < 0 {
			return true, true
		}
	}
	return false, compared
}

func sessionComponentVersion(lvl string, w *api.WallInfo, it api.RuntimeAsset) string {
	switch lvl {
	case api.LevelMicroVM:
		if it.Kind == supply.KindVMM &&
			supply.NormalizeItemName(supply.KindVMM, it.Name) == supply.NormalizeItemName(supply.KindVMM, w.Driver) {
			return strings.TrimSpace(w.Version)
		}
		if it.Kind == supply.KindKernel {
			return strings.TrimSpace(w.KernelVersion)
		}
	case api.LevelGVisor:
		if it.Kind == supply.KindGVisor {
			return strings.TrimSpace(w.Version)
		}
	}
	return ""
}

// isRuntimeLabelOlder compares two runtime labels in an ordered way so a newer
// client's label is never flagged outdated. Composite labels of the form
// "chv<V>-fc<V>-k<V>-gv<V>" compare only the tokens relevant to lvl.
func isRuntimeLabelOlder(lvl, gotRT, wantRT string) bool {
	gotRT = strings.TrimSpace(gotRT)
	wantRT = strings.TrimSpace(wantRT)
	if gotRT == "" || wantRT == "" || gotRT == wantRT {
		return false
	}
	gotTokens := parseCompositeRuntimeLabel(gotRT)
	wantTokens := parseCompositeRuntimeLabel(wantRT)
	if len(gotTokens) > 0 && len(wantTokens) > 0 {
		keys := []string{"chv", "fc", "k"}
		if lvl == api.LevelGVisor {
			keys = []string{"gv"}
		}
		for _, k := range keys {
			gv, okG := gotTokens[k]
			wv, okW := wantTokens[k]
			if !okG || !okW {
				continue
			}
			if cmp, ok := supply.CompareVersions(gv, wv); ok && cmp < 0 {
				return true
			}
		}
		return false
	}
	cmp, ok := supply.CompareVersions(gotRT, wantRT)
	return ok && cmp < 0
}

func parseCompositeRuntimeLabel(label string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(label, "-") {
		for _, prefix := range []string{"chv", "fc", "gv", "k"} {
			if rest, ok := strings.CutPrefix(part, prefix); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
				out[prefix] = rest
				break
			}
		}
	}
	return out
}
