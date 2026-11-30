package client

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

// MatchRepoSections returns the keys of repos that match origin (normalised
// without scheme or ".git", host lower-cased, path case kept), ordered broadest
// first: "/*" wildcards from shortest to longest, then any exact match last
// (isolation spec 8.3, 18.2).
func MatchRepoSections(origin string, repos map[string]PolicyLayer) []string {
	matches := MatchingRepoSections(repos, origin)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, len(matches))
	for i, m := range matches {
		out[i] = m.Pattern
	}
	return out
}

// BuildConfigLayers constructs the ordered []api.Layer stack from raw config.toml
// (all, matching repo sections, selected profile), hosts.toml (host), and an
// optional session layer, returning the active profile name and matched repo
// section names.
func BuildConfigLayers(s Settings, h *Host, repoOrigin, explicitProfile string, sessionLayer *api.Layer) (layers []api.Layer, activeProfile string, matchedRepos []string, err error) {
	allLayer := api.Layer{
		Kind:       api.LayerAll,
		Sandbox:    settingsSandboxToAPI(s),
		Network:    settingsNetworkToAPI(s),
		Classifier: classifierToAPI(&s.Classifier),
		Lock:       lockToAPI(s.Lock),
	}
	allLayer.Rules = grant.NormalizeLayerRules(allLayer)
	layers = append(layers, allLayer)
	activeProfile = s.Sandbox.Profile

	if h != nil && h.Name != "" {
		hostLayer := api.Layer{
			Kind:       api.LayerHost,
			Name:       h.Name,
			Sandbox:    hostSandboxToAPI(h.Sandbox),
			Network:    policyNetworkToAPI(h.Network),
			Classifier: classifierToAPI(h.Classifier),
			Lock:       lockToAPI(h.Lock),
		}
		hostLayer.Rules = grant.NormalizeLayerRules(hostLayer)
		layers = append(layers, hostLayer)
		if h.Sandbox != nil && h.Sandbox.Profile != "" {
			activeProfile = h.Sandbox.Profile
		}
	}

	if repoOrigin != "" {
		matchedRepos = MatchRepoSections(repoOrigin, s.Repos)
		for _, pat := range matchedRepos {
			rc := s.Repos[pat]
			rl := api.Layer{
				Kind:       api.LayerRepo,
				Name:       pat,
				Sandbox:    policySandboxToAPI(&rc.Sandbox),
				Network:    policyNetworkToAPI(&rc.Network),
				Classifier: classifierToAPI(rc.Classifier),
			}
			rl.Rules = grant.NormalizeLayerRules(rl)
			layers = append(layers, rl)
			if rc.Sandbox.Profile != "" {
				activeProfile = rc.Sandbox.Profile
			}
		}
	}

	if explicitProfile != "" {
		activeProfile = explicitProfile
	}
	if activeProfile != "" {
		pc, ok := s.Profiles[activeProfile]
		if !ok {
			return nil, "", nil, &UserError{
				Msg:  fmt.Sprintf("unknown profile %q", activeProfile),
				Hint: fmt.Sprintf("Define [profiles.%s] in config.toml or check %s config check.", activeProfile, brand.Name),
				Code: "profile_not_found",
				Kind: KindNotFound,
			}
		}
		pl := api.Layer{
			Kind:       api.LayerProfile,
			Name:       activeProfile,
			Sandbox:    policySandboxToAPI(&pc.Sandbox),
			Network:    policyNetworkToAPI(&pc.Network),
			Classifier: classifierToAPI(pc.Classifier),
		}
		pl.Rules = grant.NormalizeLayerRules(pl)
		layers = append(layers, pl)
	}

	if sessionLayer != nil {
		sl := *sessionLayer
		sl.Kind = api.LayerSession
		sl.Rules = grant.NormalizeLayerRules(sl)
		layers = append(layers, sl)
	}
	return layers, activeProfile, matchedRepos, nil
}

// CheckConfigLayerLock checks whether adding action+target at (layerKind,
// layerName) would violate a [lock] in config.toml or [host.lock] in hosts.toml,
// returning KindRefused (code policy_locked) when blocked.
func CheckConfigLayerLock(s Settings, h *Host, layerKind api.LayerKind, layerName, action, door, target string) error {
	if action != "allow" || door != string(api.DoorNet) {
		return nil
	}
	var layers []api.Layer
	if s.Lock != nil {
		layers = append(layers, api.Layer{Kind: api.LayerAll, Lock: lockToAPI(s.Lock)})
	}
	if h != nil && h.Lock != nil {
		layers = append(layers, api.Layer{Kind: api.LayerHost, Name: h.Name, Lock: lockToAPI(h.Lock)})
	}
	if len(layers) == 0 {
		return nil
	}
	layers = append(layers, api.Layer{
		Kind: layerKind,
		Name: layerName,
		Rules: []api.Rule{{
			Action:    action,
			Door:      door,
			Target:    target,
			Layer:     layerKind,
			LayerName: layerName,
		}},
	})
	if _, err := grant.Merge(layers, grant.MergeOptions{Now: time.Now()}); err != nil {
		if ple, ok := grant.IsPolicyLocked(err); ok {
			return &UserError{Msg: ple.Message, Hint: ple.Hint, Code: "policy_locked", Kind: KindRefused}
		}
		return err
	}
	return nil
}

// ApplySetOverride parses one `--set section.key=value` expression and writes
// it into the session layer (isolation spec 8.2, 9.1).
func ApplySetOverride(layer *api.Layer, expr string) error {
	key, val, ok := strings.Cut(expr, "=")
	if !ok || strings.TrimSpace(key) == "" {
		return &UserError{
			Msg:  fmt.Sprintf("--set %q must have the form key=value", expr),
			Hint: "Pass a setting such as --set network.unknown=deny or --set sandbox.preset=locked.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	key = strings.ToLower(strings.TrimSpace(key))
	val = strings.TrimSpace(val)
	if strings.HasPrefix(key, "sandbox.") {
		return applySetSandbox(layer, key, val)
	}
	if strings.HasPrefix(key, "network.") {
		return applySetNetwork(layer, key, val)
	}
	if strings.HasPrefix(key, "classifier.") {
		return applySetClassifier(layer, key, val)
	}
	return &UserError{
		Msg:  fmt.Sprintf("--set: unknown setting %q", key),
		Hint: "Use a key under sandbox.*, network.* or classifier.*.",
		Code: "bad_value",
		Kind: KindUsage,
	}
}

func parseSetBool(key, val string) (*bool, error) {
	b, err := strconv.ParseBool(val)
	if err != nil {
		return nil, &UserError{
			Msg:  fmt.Sprintf("--set %s=%q: expected true or false", key, val),
			Hint: "Pass true or false.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	return &b, nil
}

func applySetSandbox(layer *api.Layer, key, val string) error {
	if layer.Sandbox == nil {
		layer.Sandbox = &api.LayerSandbox{}
	}
	sb := layer.Sandbox
	switch key {
	case "sandbox.wall":
		sb.Wall = val
	case "sandbox.preset":
		sb.Preset = val
	case "sandbox.system":
		sb.System = val
	case "sandbox.image":
		sb.Image = val
	case "sandbox.disk_max":
		sb.DiskMax = val
	case "sandbox.idle_stop":
		sb.IdleStop = val
	case "sandbox.paste":
		sb.Paste = val
	case "sandbox.pull_max":
		sb.PullMax = val
	case "sandbox.cp_max":
		sb.CPMax = val
	case "sandbox.package_managers":
		sb.PackageManagers = val
	case "sandbox.shell":
		sb.Shell = val
	case "sandbox.memory":
		sb.Memory = val
	case "sandbox.copy_max":
		sb.CopyMax = val
	case "sandbox.seed_max":
		sb.SeedMax = val
	case "sandbox.max_run":
		sb.MaxRun = val
	case "sandbox.cpus":
		n, err := strconv.Atoi(val)
		if err != nil || n <= 0 {
			return &UserError{Msg: fmt.Sprintf("--set sandbox.cpus=%q: must be a positive integer", val), Hint: "Pass a positive whole number such as 2.", Code: "bad_value", Kind: KindUsage}
		}
		sb.CPUs = &n
	case "sandbox.checkpoints":
		n, err := strconv.Atoi(val)
		if err != nil || api.CheckCheckpoints(n) != nil {
			return &UserError{Msg: fmt.Sprintf("--set sandbox.checkpoints=%q: must be a whole number from 0 to %d", val, api.MaxCheckpoints), Hint: "Pass 0 to turn checkpoints off, or a positive number such as 10.", Code: "bad_value", Kind: KindUsage}
		}
		sb.Checkpoints = &n
	case "sandbox.docker":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.Docker = bp
	case "sandbox.sudo":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.Sudo = bp
	case "sandbox.push":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.Push = bp
	case "sandbox.keep_caches":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.KeepCaches = bp
	case "sandbox.decoys":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.Decoys = bp
	case "sandbox.idle_keep_memory":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		sb.IdleKeepMemory = bp
	case "sandbox.host":
		raw, err := parseSetHostRule(val)
		if err != nil {
			return err
		}
		sb.Host = raw
	case "sandbox.secrets":
		items := splitSetList(val)
		if len(items) == 0 {
			return &UserError{Msg: `--set sandbox.secrets cannot be empty`, Hint: "Pass a secret name or !NAME to drop one.", Code: "bad_value", Kind: KindUsage}
		}
		sb.Secrets = append(sb.Secrets, items...)
	case "sandbox.ssh_keys":
		items := splitSetList(val)
		if len(items) == 0 {
			return &UserError{Msg: `--set sandbox.ssh_keys cannot be empty`, Hint: "Pass an SSH key name or !NAME to drop one.", Code: "bad_value", Kind: KindUsage}
		}
		sb.SSHKeys = append(sb.SSHKeys, items...)
	default:
		return &UserError{Msg: fmt.Sprintf("--set: unknown setting %q", key), Hint: "Check config.toml keys with " + brand.Name + " config check.", Code: "bad_value", Kind: KindUsage}
	}
	return nil
}

func splitSetList(val string) []string {
	var out []string
	for _, part := range strings.Split(val, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseSetHostRule(val string) ([]string, error) {
	items := splitSetList(val)
	if len(items) == 0 {
		return nil, &UserError{
			Msg:  "--set sandbox.host cannot be empty",
			Hint: `Pass a host name, a comma-separated list of host names, or "auto".`,
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	var raw any = items
	if len(items) == 1 {
		raw = items[0]
	}
	rule, _, err := ParseHostRule(raw)
	if err != nil {
		return nil, &UserError{
			Msg:  "--set sandbox.host: " + err.Error(),
			Hint: `Pass a host name, a comma-separated list of host names, or "auto".`,
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if rule.Auto {
		return []string{HostAuto}, nil
	}
	return rule.Hosts, nil
}

func applySetNetwork(layer *api.Layer, key, val string) error {
	if layer.Network == nil {
		layer.Network = &api.LayerNetwork{}
	}
	nw := layer.Network
	switch key {
	case "network.unknown":
		nw.Unknown = val
	case "network.lan":
		bp, err := parseSetBool(key, val)
		if err != nil {
			return err
		}
		nw.LAN = bp
	case "network.hold":
		nw.Hold = val
	case "network.ask_open":
		nw.AskOpen = val
	case "network.upload_budget":
		_, canon, err := CheckUploadBudget(val)
		if err != nil {
			return err
		}
		nw.UploadBudget = canon
	case "network.min_release_age":
		nw.MinReleaseAge = val
	case "network.model_budget":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < 0 {
			return &UserError{Msg: fmt.Sprintf("--set network.model_budget=%q: must be 0 or positive", val), Hint: "Pass a non-negative token limit.", Code: "bad_value", Kind: KindUsage}
		}
		nw.ModelBudget = &n
	default:
		return &UserError{Msg: fmt.Sprintf("--set: unknown setting %q", key), Hint: "Check config.toml keys with " + brand.Name + " config check.", Code: "bad_value", Kind: KindUsage}
	}
	return nil
}

func applySetClassifier(layer *api.Layer, key, val string) error {
	if layer.Classifier == nil {
		layer.Classifier = &api.LayerClassifier{}
	}
	cl := layer.Classifier
	switch key {
	case "classifier.judge":
		cl.Judge = val
	case "classifier.endpoint":
		cl.Endpoint = val
	case "classifier.model":
		cl.Model = val
	case "classifier.key":
		cl.Key = val
	case "classifier.command":
		cl.Command = val
	case "classifier.unsure":
		cl.Unsure = val
	case "classifier.max_scope":
		cl.MaxScope = val
	case "classifier.timeout":
		cl.Timeout = val
	case "classifier.popularity":
		cl.Popularity = val
	default:
		return &UserError{Msg: fmt.Sprintf("--set: unknown setting %q", key), Hint: "Check config.toml keys with " + brand.Name + " config check.", Code: "bad_value", Kind: KindUsage}
	}
	return nil
}

func settingsSandboxToAPI(s Settings) *api.LayerSandbox {
	sb := s.Sandbox
	out := &api.LayerSandbox{
		Wall:            sb.Wall,
		Preset:          sb.Preset,
		Profile:         sb.Profile,
		System:          sb.System,
		Image:           sb.Image,
		DiskMax:         sb.DiskMax,
		Checkpoints:     cloneIntPtr(sb.Checkpoints),
		IdleStop:        sb.IdleStop,
		IdleKeepMemory:  cloneBoolPtrVal(sb.IdleKeepMemory),
		Paste:           sb.Paste,
		PullMax:         sb.PullMax,
		CPMax:           sb.CPMax,
		PackageManagers: sb.PackageManagers,
		Shell:           sb.Shell,
		Memory:          sb.Memory,
		CopyMax:         sb.CopyMax,
		SeedMax:         sb.SeedMax,
		KeepCaches:      sb.KeepCaches,
		Decoys:          cloneBoolPtr(sb.Decoys),
		MaxRun:          sb.MaxRun,
		Host:            HostRuleStrings(sb.Host),
		Mounts:          slices.Clone(sb.Mounts),
		Secrets:         slices.Clone(sb.Secrets),
		SSHKeys:         slices.Clone(sb.SSHKeys),
		Include:         slices.Clone(sb.Include),
		Keep:            slices.Clone(sb.Keep),
		CopyIn:          slices.Clone(sb.CopyIn),
		Caches:          slices.Clone(sb.Caches),
		Env:             maps.Clone(sb.Env),
	}
	if sb.CPUs > 0 {
		n := sb.CPUs
		out.CPUs = &n
	}
	if sb.Docker {
		out.Docker = boolPtr(true)
	}
	if sb.Sudo {
		out.Sudo = boolPtr(true)
	}
	if sb.Push {
		out.Push = boolPtr(true)
	}
	return out
}

func settingsNetworkToAPI(s Settings) *api.LayerNetwork {
	nw := s.Network
	out := &api.LayerNetwork{
		Allow:         slices.Clone(nw.Allow),
		Deny:          slices.Clone(nw.Deny),
		Push:          slices.Clone(nw.Push),
		Unknown:       nw.Unknown,
		LAN:           nw.LAN,
		Hold:          nw.Hold,
		AskOpen:       nw.AskOpen,
		UploadBudget:  nw.UploadBudget,
		MinReleaseAge: nw.MinReleaseAge,
	}
	if nw.ModelBudget > 0 {
		v := nw.ModelBudget
		out.ModelBudget = &v
	}
	if len(nw.ModelTools) > 0 {
		out.ModelTools = make(map[string][]string, len(nw.ModelTools))
		for k, v := range nw.ModelTools {
			out.ModelTools[k] = slices.Clone(v)
		}
	}
	return out
}
