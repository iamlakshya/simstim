package grant

import (
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// mergeRepoFile applies an untrusted repository file (spec 8.2 rule 6, 8.5):
// it only narrows (stronger wall, tighter preset, stricter unknown, denies).
// Allows apply only when listed in acceptedProposals; classifier and lock are ignored.
func mergeRepoFile(p *api.Policy, l api.Layer, accepted map[string]bool, now time.Time, lockedVals map[string]string, locks []api.Rule, allRules *[]api.Rule) error {
	origin := LayerLabel(l.Kind, l.Name)
	mergeRepoFileScalars(p, l, origin, lockedVals)
	for _, r := range l.Rules {
		if r.Action == "deny" || (r.Action == "allow" && accepted[r.Target]) {
			if err := appendMergedRule(locks, r, origin, now, allRules); err != nil {
				return err
			}
		}
	}
	return nil
}

func mergeRepoFileScalars(p *api.Policy, l api.Layer, origin string, lockedVals map[string]string) {
	canSet := func(key, val string) bool {
		lv, locked := lockedVals[key]
		return !locked || lv == val
	}
	if sb := l.Sandbox; sb != nil {
		if sb.Wall != "" && sb.Wall != "auto" && wallRank(sb.Wall) > wallRank(p.Sandbox.Wall) && canSet("sandbox.wall", sb.Wall) {
			p.Sandbox.Wall = sb.Wall
			p.ValueSources["sandbox.wall"] = origin
		}
		if sb.Preset != "" && presetTightness(sb.Preset) > presetTightness(p.Sandbox.Preset) && canSet("sandbox.preset", sb.Preset) {
			p.Sandbox.Preset = sb.Preset
			p.ValueSources["sandbox.preset"] = origin
		}
	}
	if nw := l.Network; nw != nil {
		if nw.Unknown != "" && unknownStrictness(nw.Unknown) > unknownStrictness(p.Network.Unknown) && canSet("network.unknown", nw.Unknown) {
			p.Network.Unknown = nw.Unknown
			p.ValueSources["network.unknown"] = origin
		}
		if nw.LAN != nil && !*nw.LAN && canSet("network.lan", "false") {
			f := false
			p.Network.LAN = &f
			p.ValueSources["network.lan"] = origin
		}
	}
}

func presetTightness(preset string) int {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "open":
		return 1
	case "balanced":
		return 2
	case "locked":
		return 3
	default:
		return 0
	}
}

func unknownStrictness(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "allow":
		return 1
	case "classify":
		return 2
	case "ask":
		return 3
	case "deny":
		return 4
	default:
		return 0
	}
}
