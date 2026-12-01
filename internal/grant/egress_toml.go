package grant

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func appendMergedRule(locks []api.Rule, r api.Rule, origin string, now time.Time, allRules *[]api.Rule) error {
	if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
		return nil
	}
	if r.Door == string(api.DoorNet) {
		if r.Action == "deny" {
			if _, err := ParseNetRule(r.Target, true); err != nil {
				return fmt.Errorf("invalid deny rule %q in %s: %w", r.Target, origin, err)
			}
		}
		if r.Action == "allow" {
			lockRule, blocked, err := findBlockingLock(locks, r.Target)
			if err != nil {
				return err
			}
			if blocked {
				return newLockedRuleError(lockRule, r.Target)
			}
		}
	}
	*allRules = append(*allRules, r)
	return nil
}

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

func resolveWallLevel(p *api.Policy, configWall, configWallSrc, sessionWall string, lockedVals map[string]string, opts MergeOptions) error {
	if lockedWall, locked := lockedVals["sandbox.wall"]; locked && lockedWall != "" {
		if opts.Floor != "" && !opts.Downgrade && wallRank(lockedWall) < wallRank(opts.Floor) {
			return newLockedValueError(p.LockedKeys["sandbox.wall"], "sandbox.wall", lockedWall, opts.Floor)
		}
		p.Sandbox.Wall = lockedWall
		p.ValueSources["sandbox.wall"] = "lock:" + p.LockedKeys["sandbox.wall"]
		return nil
	}
	if sessionWall != "" && sessionWall != "auto" {
		if opts.Downgrade || wallRank(sessionWall) >= wallRank(opts.Floor) {
			p.Sandbox.Wall = sessionWall
			p.ValueSources["sandbox.wall"] = "session"
			return nil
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
	return nil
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

type egressTOMLDoc struct {
	Session    string                `toml:"session,omitempty"`
	Agent      string                `toml:"agent,omitempty"`
	Sandbox    egressTOMLSandbox     `toml:"sandbox"`
	Network    egressTOMLNetwork     `toml:"network"`
	Classifier *egressTOMLClassifier `toml:"classifier,omitempty"`
	Lock       *egressTOMLLock       `toml:"lock,omitempty"`
}

type egressTOMLSandbox struct {
	Preset          string `toml:"preset"`
	PackageManagers string `toml:"package_managers,omitempty"`
}

type egressTOMLNetwork struct {
	Allow         []string            `toml:"allow,omitempty"`
	Deny          []string            `toml:"deny,omitempty"`
	Push          []string            `toml:"push,omitempty"`
	LAN           *bool               `toml:"lan,omitempty"`
	Unknown       string              `toml:"unknown"`
	Hold          string              `toml:"hold,omitempty"`
	AskOpen       string              `toml:"ask_open,omitempty"`
	MinReleaseAge string              `toml:"min_release_age,omitempty"`
	ModelBudget   int64               `toml:"model_budget,omitempty"`
	UploadBudget  string              `toml:"upload_budget,omitempty"`
	ModelTools    map[string][]string `toml:"model_tools,omitempty"`
}

type egressTOMLClassifier struct {
	Judge      string `toml:"judge,omitempty"`
	Endpoint   string `toml:"endpoint,omitempty"`
	Model      string `toml:"model,omitempty"`
	Key        string `toml:"key,omitempty"`
	Command    string `toml:"command,omitempty"`
	Unsure     string `toml:"unsure,omitempty"`
	MaxScope   string `toml:"max_scope,omitempty"`
	Timeout    string `toml:"timeout,omitempty"`
	Rate       int    `toml:"rate,omitempty"`
	RDAP       *bool  `toml:"rdap,omitempty"`
	Popularity string `toml:"popularity,omitempty"`
}

type egressTOMLLock struct {
	Network *egressTOMLLockNetwork `toml:"network,omitempty"`
}

type egressTOMLLockNetwork struct {
	Deny []string `toml:"deny,omitempty"`
}

// BuildEgressTOML serialises a merged Policy into the TOML document consumed by
// internal/egress.ParsePolicy.
func BuildEgressTOML(p *api.Policy, session, agent string) string {
	preset := p.Sandbox.Preset
	if preset == "" {
		preset = api.DefaultSandboxPreset
	}
	unknown := p.Network.Unknown
	if unknown == "" {
		unknown = "deny"
	}
	doc := egressTOMLDoc{
		Session: session,
		Agent:   agent,
		Sandbox: egressTOMLSandbox{
			Preset:          preset,
			PackageManagers: p.Sandbox.PackageManagers,
		},
		Network: egressTOMLNetwork{
			Allow:         p.Network.Allow,
			Deny:          p.Network.Deny,
			Push:          p.Network.Push,
			LAN:           p.Network.LAN,
			Unknown:       unknown,
			Hold:          p.Network.Hold,
			AskOpen:       p.Network.AskOpen,
			MinReleaseAge: p.Network.MinReleaseAge,
			UploadBudget:  p.Network.UploadBudget,
			ModelTools:    p.Network.ModelTools,
		},
	}
	if p.Network.ModelBudget != nil && *p.Network.ModelBudget > 0 {
		doc.Network.ModelBudget = *p.Network.ModelBudget
	}
	if cl := buildEgressTOMLClassifier(p.Classifier, unknown == "classify"); cl != nil {
		doc.Classifier = cl
	}
	if len(p.Locks) > 0 {
		lockDenies := make([]string, 0, len(p.Locks))
		for _, lr := range p.Locks {
			if lr.Door == string(api.DoorNet) && lr.Action == "deny" {
				lockDenies = append(lockDenies, lr.Target)
			}
		}
		if len(lockDenies) > 0 {
			doc.Lock = &egressTOMLLock{
				Network: &egressTOMLLockNetwork{Deny: lockDenies},
			}
		}
	}
	b, err := toml.Marshal(doc)
	if err != nil {
		panic(fmt.Sprintf("grant: marshal egress TOML: %v", err))
	}
	return string(b)
}

func buildEgressTOMLClassifier(c api.LayerClassifier, force bool) *egressTOMLClassifier {
	hasAny := c.Judge != "" || c.Endpoint != "" || c.Model != "" || c.Key != "" ||
		c.Command != "" || c.Unsure != "" || c.MaxScope != "" || c.Timeout != "" ||
		(c.Rate != nil && *c.Rate > 0) || c.RDAP != nil || c.Popularity != ""
	if !hasAny && !force {
		return nil
	}
	cl := &egressTOMLClassifier{
		Judge:      c.Judge,
		Endpoint:   c.Endpoint,
		Model:      c.Model,
		Key:        c.Key,
		Command:    c.Command,
		Unsure:     c.Unsure,
		MaxScope:   c.MaxScope,
		Timeout:    c.Timeout,
		RDAP:       c.RDAP,
		Popularity: c.Popularity,
	}
	if c.Rate != nil && *c.Rate > 0 {
		cl.Rate = *c.Rate
	}
	return cl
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

type classifierStrField struct {
	key string
	ptr func(*api.LayerClassifier) *string
}

// classifierStrFields is the single table of string classifier settings used
// by lock collection, lock application and layer merging so they never drift.
var classifierStrFields = []classifierStrField{
	{"classifier.judge", func(c *api.LayerClassifier) *string { return &c.Judge }},
	{"classifier.endpoint", func(c *api.LayerClassifier) *string { return &c.Endpoint }},
	{"classifier.model", func(c *api.LayerClassifier) *string { return &c.Model }},
	{"classifier.key", func(c *api.LayerClassifier) *string { return &c.Key }},
	{"classifier.command", func(c *api.LayerClassifier) *string { return &c.Command }},
	{"classifier.unsure", func(c *api.LayerClassifier) *string { return &c.Unsure }},
	{"classifier.max_scope", func(c *api.LayerClassifier) *string { return &c.MaxScope }},
	{"classifier.timeout", func(c *api.LayerClassifier) *string { return &c.Timeout }},
	{"classifier.popularity", func(c *api.LayerClassifier) *string { return &c.Popularity }},
}

func collectClassifierLocks(cl *api.LayerClassifier, setLock func(key, val string)) {
	for _, f := range classifierStrFields {
		setLock(f.key, *f.ptr(cl))
	}
	if cl.Rate != nil {
		setLock("classifier.rate", strconv.Itoa(*cl.Rate))
	}
	if cl.RDAP != nil {
		setLock("classifier.rdap", strconv.FormatBool(*cl.RDAP))
	}
}

func applyClassifierLockScalar(dst *api.LayerClassifier, key, val string) bool {
	for _, f := range classifierStrFields {
		if f.key == key {
			*f.ptr(dst) = val
			return true
		}
	}
	switch key {
	case "classifier.rate":
		if n, err := strconv.Atoi(val); err == nil {
			dst.Rate = &n
		}
		return true
	case "classifier.rdap":
		b := val == "true"
		dst.RDAP = &b
		return true
	default:
		return false
	}
}

func (m *layerMerger) mergeClassifier(cl *api.LayerClassifier) error {
	for _, f := range classifierStrFields {
		if err := m.setStr(f.ptr(&m.p.Classifier), f.key, *f.ptr(cl)); err != nil {
			return err
		}
	}
	if cl.Rate != nil {
		if err := m.checkScalar("classifier.rate", strconv.Itoa(*cl.Rate)); err != nil {
			return err
		}
		r := *cl.Rate
		m.p.Classifier.Rate = &r
		m.p.ValueSources["classifier.rate"] = m.origin
	}
	if err := m.setBool(&m.p.Classifier.RDAP, "classifier.rdap", cl.RDAP); err != nil {
		return err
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
