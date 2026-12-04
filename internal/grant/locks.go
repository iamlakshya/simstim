package grant

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// PolicyLockedError is returned when a narrower layer, flag or live rule tries
// to override a locked value or locked deny (isolation spec 8.2 rule 4, 9.3).
type PolicyLockedError struct {
	LockLayer string // e.g. "all" or "host:box"
	Key       string // e.g. "network.deny", "network.unknown", "sandbox.preset"
	Value     string // locked target or value
	Attempt   string // attempted target or value
	Message   string
	Hint      string
}

func (e *PolicyLockedError) Error() string {
	if e.Hint != "" {
		return e.Message + ". Try: " + e.Hint
	}
	return e.Message
}

// IsPolicyLocked reports whether err is a *PolicyLockedError.
func IsPolicyLocked(err error) (*PolicyLockedError, bool) {
	var ple *PolicyLockedError
	if errors.As(err, &ple) {
		return ple, true
	}
	return nil, false
}

func collectLocks(origin string, kind api.LayerKind, name string, lk *api.Lock, vals map[string]string, sources map[string]string, lockRules *[]api.Rule) error {
	var firstErr error
	setLock := func(key, val string) {
		if firstErr != nil || val == "" {
			return
		}
		if prev, exists := vals[key]; exists && prev != val {
			firstErr = newLockedValueError(sources[key], key, prev, val)
			return
		}
		vals[key] = val
		sources[key] = origin
	}
	addDeny := func(targets []string) {
		for _, target := range targets {
			if firstErr != nil {
				return
			}
			if _, err := ParseNetRule(target, true); err != nil {
				firstErr = err
				return
			}
			r := FillRuleID(api.Rule{
				Action:    "deny",
				Door:      string(api.DoorNet),
				Target:    target,
				Layer:     kind,
				LayerName: name,
				Locked:    true,
			})
			*lockRules = append(*lockRules, r)
		}
	}
	addDeny(lk.Deny)
	if lk.Sandbox != nil {
		collectSandboxLocks(lk.Sandbox, setLock)
	}
	if lk.Network != nil {
		collectNetworkLocks(lk.Network, setLock, addDeny)
	}
	if lk.Classifier != nil {
		collectClassifierLocks(lk.Classifier, setLock)
	}
	return firstErr
}

func collectSandboxLocks(sb *api.LayerSandbox, setLock func(key, val string)) {
	setLock("sandbox.wall", sb.Wall)
	setLock("sandbox.preset", sb.Preset)
	setLock("sandbox.system", sb.System)
	setLock("sandbox.idle_stop", sb.IdleStop)
	setLock("sandbox.paste", sb.Paste)
	setLock("sandbox.package_managers", sb.PackageManagers)
	if sb.Sudo != nil {
		setLock("sandbox.sudo", strconv.FormatBool(*sb.Sudo))
	}
	if sb.Docker != nil {
		setLock("sandbox.docker", strconv.FormatBool(*sb.Docker))
	}
	if sb.Push != nil {
		setLock("sandbox.push", strconv.FormatBool(*sb.Push))
	}
	if sb.IdleKeepMemory != nil {
		setLock("sandbox.idle_keep_memory", strconv.FormatBool(*sb.IdleKeepMemory))
	}
	if sb.Checkpoints != nil {
		setLock("sandbox.checkpoints", strconv.Itoa(*sb.Checkpoints))
	}
	if sb.Decoys != nil {
		setLock("sandbox.decoys", strconv.FormatBool(*sb.Decoys))
	}
}

func collectNetworkLocks(nw *api.LayerNetwork, setLock func(key, val string), addDeny func([]string)) {
	setLock("network.unknown", nw.Unknown)
	if nw.LAN != nil {
		setLock("network.lan", strconv.FormatBool(*nw.LAN))
	}
	setLock("network.min_release_age", nw.MinReleaseAge)
	setLock("network.upload_budget", nw.UploadBudget)
	if nw.ModelBudget != nil {
		setLock("network.model_budget", strconv.FormatInt(*nw.ModelBudget, 10))
	}
	addDeny(nw.Deny)
}

func applyLockedScalars(p *api.Policy, lockedVals map[string]string) {
	for k, v := range lockedVals {
		src := "lock:" + p.LockedKeys[k]
		if !applyClassifierLockScalar(&p.Classifier, k, v) {
			switch k {
			case "sandbox.wall":
				p.Sandbox.Wall = v
			case "sandbox.preset":
				p.Sandbox.Preset = v
			case "sandbox.system":
				p.Sandbox.System = v
			case "sandbox.idle_stop":
				p.Sandbox.IdleStop = v
			case "sandbox.paste":
				p.Sandbox.Paste = v
			case "sandbox.package_managers":
				p.Sandbox.PackageManagers = v
			case "sandbox.sudo":
				b := v == "true"
				p.Sandbox.Sudo = &b
			case "sandbox.docker":
				b := v == "true"
				p.Sandbox.Docker = &b
			case "sandbox.push":
				b := v == "true"
				p.Sandbox.Push = &b
			case "sandbox.idle_keep_memory":
				b := v == "true"
				p.Sandbox.IdleKeepMemory = &b
			case "sandbox.checkpoints":
				if n, err := strconv.Atoi(v); err == nil {
					p.Sandbox.Checkpoints = &n
				}
			case "sandbox.decoys":
				b := v == "true"
				p.Sandbox.Decoys = &b
			case "network.unknown":
				p.Network.Unknown = v
			case "network.lan":
				b := v == "true"
				p.Network.LAN = &b
			case "network.min_release_age":
				p.Network.MinReleaseAge = v
			case "network.upload_budget":
				p.Network.UploadBudget = v
			case "network.model_budget":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					p.Network.ModelBudget = &n
				}
			}
		}
		p.ValueSources[k] = src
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

func findBlockingLock(locks []api.Rule, cand NetRule) (api.Rule, bool, error) {
	if len(locks) == 0 {
		return api.Rule{}, false, nil
	}
	for _, r := range locks {
		if r.Door != string(api.DoorNet) {
			continue
		}
		lr, err := ParseNetRule(r.Target, true)
		if err != nil {
			return api.Rule{}, false, fmt.Errorf("invalid lock rule %q: %w", r.Target, err)
		}
		if locked, _ := MatchesAnyNetLock([]NetRule{lr}, cand); locked {
			return r, true, nil
		}
	}
	return api.Rule{}, false, nil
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
