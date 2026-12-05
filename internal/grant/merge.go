package grant

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// MergeOptions supplies runtime context when merging layers.
type MergeOptions struct {
	// Floor is the host's wall_floor (none, process, gvisor, microvm).
	Floor string
	// Downgrade allows an explicit session wall level below Floor.
	Downgrade bool
	// AcceptedProposals lists allow targets approved for a repo_file hash.
	AcceptedProposals map[string]bool
	// Now is the clock for filtering expired rules (defaults to time.Now).
	Now time.Time
}

// Merge merges layers according to isolation spec 8.2 (with decision 0053
// deny-wins semantics for network destinations):
//   - Layer order: built-in, all, host, repository sections, repo file
//     (narrowing only), profile (after repository), session, lockdown.
//   - Narrower layers override broader ones for scalar values.
//   - Lists add up across layers; a leading "!" drops an inherited item.
//   - env merges by variable name (narrower wins).
//   - [lock] at all or host locks scalar values and network denies; any
//     narrower override fails with *PolicyLockedError (code policy_locked).
//   - Wall level is the strongest of host floor and config layers, raising
//     weaker config layers to the floor with WallNotice (question 90).
func Merge(layers []api.Layer, opts MergeOptions) (*api.Policy, error) {
	ordered := make([]api.Layer, len(layers))
	copy(ordered, layers)
	slices.SortStableFunc(ordered, func(a, b api.Layer) int {
		return LayerOrder(a.Kind) - LayerOrder(b.Kind)
	})

	defCheckpoints, defDecoys := api.DefaultCheckpoints, true
	p := &api.Policy{
		Sandbox: api.LayerSandbox{
			Preset:          api.DefaultSandboxPreset,
			Paste:           "images-and-pdf",
			PackageManagers: api.DefaultPackageManagers,
			System:          api.DefaultSandboxSystem,
			PullMax:         api.DefaultPullMax,
			CopyMax:         "64M",
			SeedMax:         "512M",
			Checkpoints:     &defCheckpoints,
			Decoys:          &defDecoys,
		},
		Network: api.LayerNetwork{
			Unknown:       api.DefaultNetworkUnknown,
			MinReleaseAge: api.DefaultMinReleaseAge,
			UploadBudget:  api.DefaultUploadBudget,
		},
		ValueSources: map[string]string{
			"sandbox.preset":           "built-in",
			"sandbox.paste":            "built-in",
			"sandbox.package_managers": "built-in",
			"sandbox.system":           "built-in",
			"sandbox.checkpoints":      "built-in",
			"sandbox.decoys":           "built-in",
			"network.unknown":          "built-in",
			"network.min_release_age":  "built-in",
			"network.upload_budget":    "built-in",
		},
		LockedKeys: map[string]string{},
		Layers:     make([]api.Layer, 0, len(ordered)),
	}

	// Track locked scalar values (key -> value) and lock origins (key -> layer label).
	lockedVals := map[string]string{}
	var lockRules []api.Rule
	var allRules []api.Rule

	// First pass: collect all locks from all and host layers (repo_file cannot lock).
	for _, l := range ordered {
		if l.Lock == nil || (l.Kind != api.LayerAll && l.Kind != api.LayerHost) {
			continue
		}
		origin := LayerLabel(l.Kind, l.Name)
		if err := collectLocks(origin, l.Kind, l.Name, l.Lock, lockedVals, p.LockedKeys, &lockRules); err != nil {
			return nil, err
		}
	}
	p.Locks = dedupAndSortRules(lockRules)

	// Apply locked scalar values immediately as authoritative defaults.
	applyLockedScalars(p, lockedVals)

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	// Second pass: merge each layer in precedence order.
	wallState := &wallTrack{}
	if lw, ok := lockedVals["sandbox.wall"]; ok {
		wallState.configWall = lw
		wallState.configWallSrc = "lock:" + p.LockedKeys["sandbox.wall"]
	}
	for _, l := range ordered {
		if err := mergeOneLayer(p, l, opts, now, lockedVals, wallState, &allRules); err != nil {
			return nil, err
		}
	}

	// Resolve effective wall level against host floor (spec 8.2 rule 5, Q90).
	if err := resolveWallLevel(p, wallState.configWall, wallState.configWallSrc, wallState.sessionWall, lockedVals, opts); err != nil {
		return nil, err
	}

	p.Rules = dedupAndSortRulesAt(allRules, now)
	rebuildMergedNetworkLists(p)
	p.LayersHash = LayersHash(p.Layers)
	return p, nil
}

func mergeOneLayer(p *api.Policy, l api.Layer, opts MergeOptions, now time.Time, lockedVals map[string]string, wt *wallTrack, allRules *[]api.Rule) error {
	cp := l
	cp.Rules = normalizeLayerRulesAt(l, now)
	p.Layers = append(p.Layers, cp)
	origin := LayerLabel(l.Kind, l.Name)

	if l.Kind == api.LayerLockdown {
		applyLockdownLayer(p, allRules)
		return nil
	}

	if l.Kind == api.LayerRepoFile {
		if err := mergeRepoFile(p, cp, opts.AcceptedProposals, now, lockedVals, p.Locks, allRules); err != nil {
			return err
		}
		if _, locked := lockedVals["sandbox.wall"]; !locked &&
			cp.Sandbox != nil && cp.Sandbox.Wall != "" && cp.Sandbox.Wall != "auto" && wallRank(cp.Sandbox.Wall) > wallRank(wt.configWall) {
			wt.configWall = cp.Sandbox.Wall
			wt.configWallSrc = origin
		}
		return nil
	}

	if err := mergeLayerValues(p, cp, origin, lockedVals); err != nil {
		return err
	}
	if cp.Sandbox != nil && cp.Sandbox.Wall != "" {
		if cp.Kind == api.LayerSession {
			wt.sessionWall = cp.Sandbox.Wall
		} else if cp.Sandbox.Wall != "auto" && wallRank(cp.Sandbox.Wall) >= wallRank(wt.configWall) {
			wt.configWall = cp.Sandbox.Wall
			wt.configWallSrc = origin
		}
	}
	for _, r := range cp.Rules {
		if err := appendMergedRule(p.Locks, r, origin, now, allRules); err != nil {
			return err
		}
	}
	return nil
}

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
			cand, err := ParseNetRule(r.Target, false)
			if err != nil {
				return fmt.Errorf("invalid allow rule %q in %s: %w", r.Target, origin, err)
			}
			lockRule, blocked, err := findBlockingLock(locks, cand)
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

func mergeLayerValues(p *api.Policy, l api.Layer, origin string, lockedVals map[string]string) error {
	m := &layerMerger{p: p, origin: origin, lockedVals: lockedVals}
	if l.Sandbox != nil {
		if err := m.mergeSandbox(l.Sandbox); err != nil {
			return err
		}
	}
	if l.Network != nil {
		if err := m.mergeNetwork(l.Network); err != nil {
			return err
		}
	}
	if l.Classifier != nil {
		if err := m.mergeClassifier(l.Classifier); err != nil {
			return err
		}
	}
	return nil
}

type layerMerger struct {
	p          *api.Policy
	origin     string
	lockedVals map[string]string
}

func (m *layerMerger) mergeSandbox(sb *api.LayerSandbox) error {
	for _, pair := range []struct {
		dst *string
		key string
		val string
	}{
		{&m.p.Sandbox.Wall, "sandbox.wall", sb.Wall},
		{&m.p.Sandbox.Preset, "sandbox.preset", sb.Preset},
		{&m.p.Sandbox.Profile, "sandbox.profile", sb.Profile},
		{&m.p.Sandbox.System, "sandbox.system", sb.System},
		{&m.p.Sandbox.Image, "sandbox.image", sb.Image},
		{&m.p.Sandbox.DiskMax, "sandbox.disk_max", sb.DiskMax},
		{&m.p.Sandbox.IdleStop, "sandbox.idle_stop", sb.IdleStop},
		{&m.p.Sandbox.Paste, "sandbox.paste", sb.Paste},
		{&m.p.Sandbox.PullMax, "sandbox.pull_max", sb.PullMax},
		{&m.p.Sandbox.CPMax, "sandbox.cp_max", sb.CPMax},
		{&m.p.Sandbox.PackageManagers, "sandbox.package_managers", sb.PackageManagers},
		{&m.p.Sandbox.Shell, "sandbox.shell", sb.Shell},
		{&m.p.Sandbox.Memory, "sandbox.memory", sb.Memory},
		{&m.p.Sandbox.CopyMax, "sandbox.copy_max", sb.CopyMax},
		{&m.p.Sandbox.SeedMax, "sandbox.seed_max", sb.SeedMax},
		{&m.p.Sandbox.MaxRun, "sandbox.max_run", sb.MaxRun},
	} {
		if err := m.setStr(pair.dst, pair.key, pair.val); err != nil {
			return err
		}
	}
	for _, pair := range []struct {
		dst **bool
		key string
		val *bool
	}{
		{&m.p.Sandbox.Docker, "sandbox.docker", sb.Docker},
		{&m.p.Sandbox.Sudo, "sandbox.sudo", sb.Sudo},
		{&m.p.Sandbox.Push, "sandbox.push", sb.Push},
		{&m.p.Sandbox.KeepCaches, "sandbox.keep_caches", sb.KeepCaches},
		{&m.p.Sandbox.IdleKeepMemory, "sandbox.idle_keep_memory", sb.IdleKeepMemory},
	} {
		if err := m.setBool(pair.dst, pair.key, pair.val); err != nil {
			return err
		}
	}
	if err := m.setDecoys(sb.Decoys); err != nil {
		return err
	}
	if sb.CPUs != nil && *sb.CPUs > 0 {
		n := *sb.CPUs
		m.p.Sandbox.CPUs = &n
		m.p.ValueSources["sandbox.cpus"] = m.origin
	}
	if sb.Checkpoints != nil {
		if err := m.checkScalar("sandbox.checkpoints", strconv.Itoa(*sb.Checkpoints)); err != nil {
			return err
		}
		n := *sb.Checkpoints
		m.p.Sandbox.Checkpoints = &n
		m.p.ValueSources["sandbox.checkpoints"] = m.origin
	}
	if len(sb.Host) > 0 {
		m.p.Sandbox.Host = slices.Clone(sb.Host)
		m.p.ValueSources["sandbox.host"] = m.origin
	}
	m.p.Sandbox.Mounts = mergeAdditiveList(m.p.Sandbox.Mounts, sb.Mounts)
	m.p.Sandbox.Secrets = mergeAdditiveList(m.p.Sandbox.Secrets, sb.Secrets)
	m.p.Sandbox.SSHKeys = mergeAdditiveList(m.p.Sandbox.SSHKeys, sb.SSHKeys)
	m.p.Sandbox.Include = mergeAdditiveList(m.p.Sandbox.Include, sb.Include)
	m.p.Sandbox.Keep = mergeAdditiveList(m.p.Sandbox.Keep, sb.Keep)
	m.p.Sandbox.CopyIn = mergeAdditiveList(m.p.Sandbox.CopyIn, sb.CopyIn)
	m.p.Sandbox.Caches = mergeAdditiveList(m.p.Sandbox.Caches, sb.Caches)
	if len(sb.Env) > 0 {
		if m.p.Sandbox.Env == nil {
			m.p.Sandbox.Env = make(map[string]string, len(sb.Env))
		}
		maps.Copy(m.p.Sandbox.Env, sb.Env)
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

func (m *layerMerger) mergeNetwork(nw *api.LayerNetwork) error {
	for _, pair := range []struct {
		dst *string
		key string
		val string
	}{
		{&m.p.Network.Unknown, "network.unknown", nw.Unknown},
		{&m.p.Network.Hold, "network.hold", nw.Hold},
		{&m.p.Network.AskOpen, "network.ask_open", nw.AskOpen},
		{&m.p.Network.UploadBudget, "network.upload_budget", nw.UploadBudget},
		{&m.p.Network.MinReleaseAge, "network.min_release_age", nw.MinReleaseAge},
	} {
		if err := m.setStr(pair.dst, pair.key, pair.val); err != nil {
			return err
		}
	}
	if err := m.setBool(&m.p.Network.LAN, "network.lan", nw.LAN); err != nil {
		return err
	}
	if nw.ModelBudget != nil {
		if err := m.checkScalar("network.model_budget", strconv.FormatInt(*nw.ModelBudget, 10)); err != nil {
			return err
		}
		v := *nw.ModelBudget
		m.p.Network.ModelBudget = &v
		m.p.ValueSources["network.model_budget"] = m.origin
	}
	if len(nw.ModelTools) > 0 {
		m.p.Network.ModelTools = mergeModelTools(m.p.Network.ModelTools, nw.ModelTools)
	}
	return nil
}

func mergeModelTools(dst, add map[string][]string) map[string][]string {
	if len(add) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string][]string, len(add))
	}
	for host, tools := range add {
		merged := mergeAdditiveList(dst[host], tools)
		if len(merged) == 0 {
			delete(dst, host)
			continue
		}
		dst[host] = merged
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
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

func (m *layerMerger) setStr(dst *string, key, val string) error {
	if val == "" {
		return nil
	}
	if err := m.checkScalar(key, val); err != nil {
		return err
	}
	*dst = val
	m.p.ValueSources[key] = m.origin
	return nil
}

func (m *layerMerger) setBool(dst **bool, key string, val *bool) error {
	if val == nil {
		return nil
	}
	if err := m.checkScalar(key, strconv.FormatBool(*val)); err != nil {
		return err
	}
	b := *val
	*dst = &b
	m.p.ValueSources[key] = m.origin
	return nil
}

func (m *layerMerger) checkScalar(key, val string) error {
	if val == "" {
		return nil
	}
	if lv, locked := m.lockedVals[key]; locked && lv != val {
		return newLockedValueError(m.p.LockedKeys[key], key, lv, val)
	}
	return nil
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
