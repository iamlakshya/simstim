package grant

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// mergeRepoFile applies an untrusted repository file (spec 8.2 rule 6, 8.5):
// it only narrows (stronger wall, tighter preset, stricter unknown, denies).
// Allows apply only when listed in acceptedProposals; classifier and lock are ignored.
func mergeRepoFile(p *api.Policy, l api.Layer, accepted map[string]bool, lockedVals map[string]string, locks []api.Rule, allRules *[]api.Rule) error {
	mergeRepoFileScalars(p, l, LayerLabel(l.Kind, l.Name), lockedVals)
	for _, r := range l.Rules {
		if r.Action == "deny" {
			*allRules = append(*allRules, r)
			continue
		}
		if r.Action == "allow" && accepted[r.Target] {
			if lockRule, blocked := findBlockingLock(locks, r.Target); blocked {
				return newLockedRuleError(lockRule, r.Target)
			}
			*allRules = append(*allRules, r)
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

// mergeAdditiveList implements spec 8.2 rule 3: lists add up across layers,
// and a leading "!" drops an inherited item from the accumulated list.
func mergeAdditiveList(base, add []string) []string {
	out := slices.Clone(base)
	for _, raw := range add {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "!") {
			drop := strings.TrimSpace(item[1:])
			out = slices.DeleteFunc(out, func(s string) bool { return s == drop })
			continue
		}
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func resolveWallLevel(p *api.Policy, configWall, configWallSrc, sessionWall string, opts MergeOptions) {
	if sessionWall != "" && sessionWall != "auto" {
		if opts.Downgrade || wallRank(sessionWall) >= wallRank(opts.Floor) {
			p.Sandbox.Wall = sessionWall
			p.ValueSources["sandbox.wall"] = "session"
			return
		}
	}
	floorRank := wallRank(opts.Floor)
	cfgRank := wallRank(configWall)
	switch {
	case configWall != "" && opts.Floor != "" && cfgRank < floorRank:
		p.Sandbox.Wall = opts.Floor
		p.ValueSources["sandbox.wall"] = "host-floor"
		p.WallNotice = fmt.Sprintf("wall %s from %s is below the host's floor %s; using %s", configWall, configWallSrc, opts.Floor, opts.Floor)
	case configWall != "" && cfgRank >= floorRank:
		p.Sandbox.Wall = configWall
		if configWallSrc != "" {
			p.ValueSources["sandbox.wall"] = configWallSrc
		}
	case opts.Floor != "":
		p.Sandbox.Wall = opts.Floor
		p.ValueSources["sandbox.wall"] = "host-floor"
	}
}

func rebuildMergedNetworkLists(p *api.Policy) {
	var allows, denies, pushes []string
	for _, r := range p.Rules {
		if r.Door == string(api.DoorPush) {
			if r.Action == "allow" && !slices.Contains(pushes, r.Target) {
				pushes = append(pushes, r.Target)
			}
			continue
		}
		if r.Door != string(api.DoorNet) {
			continue
		}
		if r.Once {
			// --once rules are enforced live with atomic single-use consumption,
			// never as permanent static allows in PolicyTOML.
			continue
		}
		if r.ExpiresAt != nil {
			// --for rules are enforced live with their exact ExpiresAt deadline,
			// never as permanent static allows in PolicyTOML.
			continue
		}
		switch r.Action {
		case "allow":
			if !slices.Contains(allows, r.Target) {
				allows = append(allows, r.Target)
			}
		case "deny":
			if !slices.Contains(denies, r.Target) {
				denies = append(denies, r.Target)
			}
		}
	}
	p.Network.Allow = allows
	p.Network.Deny = denies
	p.Network.Push = pushes
}

// BuildEgressTOML serialises a merged Policy into the TOML document consumed by
// internal/egress.ParsePolicy.
func BuildEgressTOML(p *api.Policy, session, agent string) string {
	var b strings.Builder
	if session != "" {
		fmt.Fprintf(&b, "session = %s\n", strconv.Quote(session))
	}
	if agent != "" {
		fmt.Fprintf(&b, "agent = %s\n", strconv.Quote(agent))
	}
	preset := p.Sandbox.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	b.WriteString("\n[sandbox]\n")
	fmt.Fprintf(&b, "preset = %s\n", strconv.Quote(preset))
	if p.Sandbox.PackageManagers != "" {
		fmt.Fprintf(&b, "package_managers = %s\n", strconv.Quote(p.Sandbox.PackageManagers))
	}

	b.WriteString("\n[network]\n")
	if len(p.Network.Allow) > 0 {
		writeTOMLStringList(&b, "allow", p.Network.Allow)
	}
	if len(p.Network.Deny) > 0 {
		writeTOMLStringList(&b, "deny", p.Network.Deny)
	}
	if len(p.Network.Push) > 0 {
		writeTOMLStringList(&b, "push", p.Network.Push)
	}
	if p.Network.LAN != nil {
		fmt.Fprintf(&b, "lan = %t\n", *p.Network.LAN)
	}
	unknown := p.Network.Unknown
	if unknown == "" {
		unknown = "deny"
	}
	fmt.Fprintf(&b, "unknown = %s\n", strconv.Quote(unknown))
	if p.Network.Hold != "" {
		fmt.Fprintf(&b, "hold = %s\n", strconv.Quote(p.Network.Hold))
	}
	if p.Network.AskOpen != "" {
		fmt.Fprintf(&b, "ask_open = %s\n", strconv.Quote(p.Network.AskOpen))
	}
	if p.Network.MinReleaseAge != "" {
		fmt.Fprintf(&b, "min_release_age = %s\n", strconv.Quote(p.Network.MinReleaseAge))
	}
	if p.Network.ModelBudget != nil && *p.Network.ModelBudget > 0 {
		fmt.Fprintf(&b, "model_budget = %d\n", *p.Network.ModelBudget)
	}
	if p.Network.UploadBudget != "" {
		fmt.Fprintf(&b, "upload_budget = %s\n", strconv.Quote(p.Network.UploadBudget))
	}
	if len(p.Network.ModelTools) > 0 {
		b.WriteString("\n[network.model_tools]\n")
		hosts := slices.Sorted(maps.Keys(p.Network.ModelTools))
		for _, h := range hosts {
			writeTOMLStringList(&b, strconv.Quote(h), p.Network.ModelTools[h])
		}
	}

	writeLayerClassifierTOML(&b, p.Classifier, unknown == "classify")

	if len(p.Locks) > 0 {
		lockDenies := make([]string, 0, len(p.Locks))
		for _, lr := range p.Locks {
			if lr.Door == string(api.DoorNet) && lr.Action == "deny" {
				lockDenies = append(lockDenies, lr.Target)
			}
		}
		if len(lockDenies) > 0 {
			b.WriteString("\n[lock]\n")
			writeTOMLStringList(&b, "network.deny", lockDenies)
		}
	}
	return b.String()
}

func writeLayerClassifierTOML(b *strings.Builder, c api.LayerClassifier, force bool) {
	hasAny := c.Judge != "" || c.Endpoint != "" || c.Model != "" || c.Key != "" ||
		c.Command != "" || c.Unsure != "" || c.MaxScope != "" || c.Timeout != "" ||
		(c.Rate != nil && *c.Rate > 0) || c.RDAP != nil || c.Popularity != ""
	if !hasAny && !force {
		return
	}
	b.WriteString("\n[classifier]\n")
	writeOpt := func(key, val string) {
		if val != "" {
			fmt.Fprintf(b, "%s = %s\n", key, strconv.Quote(val))
		}
	}
	writeOpt("judge", c.Judge)
	writeOpt("endpoint", c.Endpoint)
	writeOpt("model", c.Model)
	writeOpt("key", c.Key)
	writeOpt("command", c.Command)
	writeOpt("unsure", c.Unsure)
	writeOpt("max_scope", c.MaxScope)
	writeOpt("timeout", c.Timeout)
	if c.Rate != nil && *c.Rate > 0 {
		fmt.Fprintf(b, "rate = %d\n", *c.Rate)
	}
	if c.RDAP != nil {
		fmt.Fprintf(b, "rdap = %t\n", *c.RDAP)
	}
	writeOpt("popularity", c.Popularity)
}

func writeTOMLStringList(b *strings.Builder, key string, items []string) {
	b.WriteString(key)
	b.WriteString(" = [")
	for i, it := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(it))
	}
	b.WriteString("]\n")
}

func wallRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "none":
		return 1
	case "process":
		return 2
	case "gvisor":
		return 3
	case "microvm":
		return 4
	default:
		return 0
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

func newLockedValueError(lockLayer, key, lockedVal, attempt string) *PolicyLockedError {
	where := "config.toml"
	hint := brand.Name + " config check, or remove " + key + " from [lock] in config.toml"
	if strings.HasPrefix(lockLayer, "host:") {
		where = "hosts.toml (" + lockLayer + ")"
		hint = "Remove " + key + " from [host.lock] in hosts.toml"
	}
	return &PolicyLockedError{
		LockLayer: lockLayer,
		Key:       key,
		Value:     lockedVal,
		Attempt:   attempt,
		Message:   fmt.Sprintf("a lock in %s fixes %s = %q, so no narrower layer can set it to %q", where, key, lockedVal, attempt),
		Hint:      hint,
	}
}

func newLockedRuleError(lockRule api.Rule, attempt string) *PolicyLockedError {
	origin := LayerLabel(lockRule.Layer, lockRule.LayerName)
	where := "config.toml"
	hint := "Remove " + lockRule.Target + " from [lock] network.deny in config.toml"
	if lockRule.Layer == api.LayerHost {
		where = "hosts.toml (" + origin + ")"
		hint = "Remove " + lockRule.Target + " from [host.lock] network.deny in hosts.toml"
	}
	return &PolicyLockedError{
		LockLayer: origin,
		Key:       "network.deny",
		Value:     lockRule.Target,
		Attempt:   attempt,
		Message:   fmt.Sprintf("a lock in %s denies %s, so no layer can allow %s", where, lockRule.Target, attempt),
		Hint:      hint,
	}
}

func (m *layerMerger) mergeClassifier(cl *api.LayerClassifier) error {
	for _, pair := range []struct {
		dst *string
		key string
		val string
	}{
		{&m.p.Classifier.Judge, "classifier.judge", cl.Judge},
		{&m.p.Classifier.Endpoint, "classifier.endpoint", cl.Endpoint},
		{&m.p.Classifier.Model, "classifier.model", cl.Model},
		{&m.p.Classifier.Key, "classifier.key", cl.Key},
		{&m.p.Classifier.Command, "classifier.command", cl.Command},
		{&m.p.Classifier.Unsure, "classifier.unsure", cl.Unsure},
		{&m.p.Classifier.MaxScope, "classifier.max_scope", cl.MaxScope},
		{&m.p.Classifier.Timeout, "classifier.timeout", cl.Timeout},
		{&m.p.Classifier.Popularity, "classifier.popularity", cl.Popularity},
	} {
		if err := m.setStr(pair.dst, pair.key, pair.val); err != nil {
			return err
		}
	}
	if cl.Rate != nil {
		r := *cl.Rate
		m.p.Classifier.Rate = &r
		m.p.ValueSources["classifier.rate"] = m.origin
	}
	if cl.RDAP != nil {
		b := *cl.RDAP
		m.p.Classifier.RDAP = &b
		m.p.ValueSources["classifier.rdap"] = m.origin
	}
	return nil
}

// setDecoys merges sandbox.decoys according to decision 0045 and spec 21.7:
// locks are checked first (refusing any conflict with policy_locked), and
// among valid layers any explicit false disables decoys so a later true cannot
// revive an earlier false.
func (m *layerMerger) setDecoys(val *bool) error {
	if val == nil {
		return nil
	}
	if err := m.checkScalar("sandbox.decoys", strconv.FormatBool(*val)); err != nil {
		return err
	}
	if !*val {
		f := false
		m.p.Sandbox.Decoys = &f
		m.p.ValueSources["sandbox.decoys"] = m.origin
		return nil
	}
	if m.p.Sandbox.Decoys == nil || *m.p.Sandbox.Decoys {
		t := true
		m.p.Sandbox.Decoys = &t
		m.p.ValueSources["sandbox.decoys"] = m.origin
	}
	return nil
}
