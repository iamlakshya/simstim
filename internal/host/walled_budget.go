package host

import (
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

type walledSettings struct {
	pkgLevel       string
	minAge         string
	modelBudget    int64
	uploadBudget   string
	idleStop       string
	idleKeepMemory *bool
	preset         string
	lan            *bool
	unknown        string
	hold           string
	askOpen        string
	allow          []string
	deny           []string
	push           []string
	modelTools     map[string][]string
	classifier     *api.ClassifierConfig
}

func (w walledSettings) classifierKey() string {
	if w.classifier == nil {
		return ""
	}
	return w.classifier.Key
}

func splitTryHint(err error, fallbackHint string) (string, string) {
	msg, hint := err.Error(), fallbackHint
	if before, after, ok := strings.Cut(msg, ". Try: "); ok {
		return before, after
	}
	return msg, hint
}

func cloneModelToolsMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src))
	for h, tools := range src {
		if len(tools) > 0 {
			out[h] = slices.Clone(tools)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func layerClassifierFromConfig(cfg *api.ClassifierConfig) *api.LayerClassifier {
	if cfg == nil {
		return nil
	}
	c := *cfg
	lc := &api.LayerClassifier{
		Judge:      c.Judge,
		Endpoint:   c.Endpoint,
		Model:      c.Model,
		Key:        c.Key,
		Command:    c.Command,
		Unsure:     c.Unsure,
		MaxScope:   c.MaxScope,
		Timeout:    c.Timeout,
		RDAP:       cloneBoolPtrHost(c.RDAP),
		Popularity: c.Popularity,
	}
	if c.Rate > 0 {
		r := c.Rate
		lc.Rate = &r
	}
	return lc
}

func layerFromWalledSettings(kind api.LayerKind, preset string, ws walledSettings, decoys *bool) api.Layer {
	if ws.preset != "" {
		preset = ws.preset
	}
	nw := &api.LayerNetwork{
		Allow:         slices.Clone(ws.allow),
		Deny:          slices.Clone(ws.deny),
		Push:          slices.Clone(ws.push),
		LAN:           cloneBoolPtrHost(ws.lan),
		Unknown:       ws.unknown,
		Hold:          ws.hold,
		AskOpen:       ws.askOpen,
		MinReleaseAge: ws.minAge,
		UploadBudget:  ws.uploadBudget,
		ModelTools:    cloneModelToolsMap(ws.modelTools),
	}
	if ws.modelBudget > 0 {
		v := ws.modelBudget
		nw.ModelBudget = &v
	}
	return api.Layer{
		Kind: kind,
		Sandbox: &api.LayerSandbox{
			Preset:          preset,
			PackageManagers: ws.pkgLevel,
			Decoys:          cloneBoolPtrHost(decoys),
		},
		Network:    nw,
		Classifier: layerClassifierFromConfig(ws.classifier),
	}
}

func cloneBoolPtrHost(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func checkWalledSettings(a NewArgs) (walledSettings, error) {
	if err := checkMicroVMOnlyOptions(a); err != nil {
		return walledSettings{}, err
	}
	pkgLevel, err := api.ParsePackageManagers(a.PackageManagers)
	if err != nil {
		return walledSettings{}, UserError("package_level_invalid", api.PackageLevelMessage(a.PackageManagers), api.PackageLevelHint)
	}
	_, minAge, err := api.ParseMinReleaseAge(a.MinReleaseAge)
	if err != nil {
		return walledSettings{}, UserError("release_age_invalid", api.ReleaseAgeMessage(a.MinReleaseAge), api.ReleaseAgeHint)
	}
	if err := api.CheckModelBudget(a.ModelBudget); err != nil {
		return walledSettings{}, UserError("model_budget_invalid", api.ModelBudgetMessage(a.ModelBudget), api.ModelBudgetHint)
	}
	_, canonUpload, err := api.ParseUploadBudget(a.UploadBudget)
	if err != nil {
		return walledSettings{}, UserError("upload_budget_invalid", api.UploadBudgetMessage(a.UploadBudget), api.UploadBudgetHint)
	}
	idleDur, err := ParseIdleStop(a.IdleStop)
	if err != nil {
		return walledSettings{}, UserError("bad_idle_stop", err.Error(), "Set [sandbox] idle_stop to a duration of 1m or more (such as 30m or 2h), or never.")
	}
	canonIdle := ""
	if idleDur > 0 {
		canonIdle = strings.TrimSpace(a.IdleStop)
	}
	preset, err := api.ParseSandboxPreset(a.Preset)
	if err != nil {
		return walledSettings{}, UserError("preset_invalid", api.SandboxPresetMessage(a.Preset), api.SandboxPresetHint)
	}
	unknown, err := api.ParseNetworkUnknown(a.NetworkUnknown)
	if err != nil {
		return walledSettings{}, UserError("network_unknown_invalid", api.NetworkUnknownMessage(a.NetworkUnknown), api.NetworkUnknownHint)
	}
	_, hold, err := api.ParseNetworkHold(a.NetworkHold)
	if err != nil {
		return walledSettings{}, UserError("network_hold_invalid", api.NetworkHoldMessage(a.NetworkHold), api.NetworkHoldHint)
	}
	_, askOpen, err := api.ParseNetworkAskOpen(a.NetworkAskOpen)
	if err != nil {
		return walledSettings{}, UserError("network_ask_open_invalid", api.NetworkAskOpenMessage(a.NetworkAskOpen), api.NetworkAskOpenHint)
	}
	pushRepos, err := validateNetworkPushRepos(a.NetworkPush)
	if err != nil {
		return walledSettings{}, err
	}
	modelTools, err := validateNetworkModelTools(a.NetworkModelTools)
	if err != nil {
		return walledSettings{}, err
	}
	var classifierCfg *api.ClassifierConfig
	if unknown == "classify" || a.Classifier != nil {
		rawCls := api.ClassifierConfig{}
		if a.Classifier != nil {
			rawCls = *a.Classifier
		}
		validCls, cerr := api.ValidateClassifierConfig(rawCls, unknown == "classify")
		if cerr != nil {
			msg, hint := splitTryHint(cerr, api.ClassifierJudgeHint)
			return walledSettings{}, UserError("classifier_invalid", msg, hint)
		}
		classifierCfg = &validCls
	}
	return walledSettings{
		pkgLevel:       pkgLevel,
		minAge:         minAge,
		modelBudget:    a.ModelBudget,
		uploadBudget:   canonUpload,
		idleStop:       canonIdle,
		idleKeepMemory: cloneBoolPtrHost(a.IdleKeepMemory),
		preset:         preset,
		lan:            a.NetworkLAN,
		unknown:        unknown,
		hold:           hold,
		askOpen:        askOpen,
		allow:          a.NetworkAllow,
		deny:           a.NetworkDeny,
		push:           pushRepos,
		modelTools:     modelTools,
		classifier:     classifierCfg,
	}, nil
}

func validateNetworkPushRepos(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		_, _, canon, err := api.NormalizePushRepo(entry)
		if err != nil {
			msg, hint := splitTryHint(err, "Pass a repository such as github.com/owner/repo.")
			return nil, UserError("network_push_invalid", msg, hint)
		}
		if !slices.Contains(out, canon) {
			out = append(out, canon)
		}
	}
	return out, nil
}

func validateNetworkModelTools(raw map[string][]string) (map[string][]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(raw))
	for host, tools := range raw {
		normHost, err := api.NormalizeModelToolHost(host)
		if err != nil {
			msg, hint := splitTryHint(err, "Use a model host such as api.anthropic.com.")
			return nil, UserError("model_tools_invalid", msg, hint)
		}
		for _, tool := range tools {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				return nil, UserError(
					"model_tools_invalid",
					fmt.Sprintf("unknown model tool grant %q for %s", tool, normHost),
					"Use web_fetch, web_search, code_execution, mcp, url_content or files.",
				)
			}
			if !slices.Contains(out[normHost], name) {
				out[normHost] = append(out[normHost], name)
			}
		}
	}
	return out, nil
}

// checkMicroVMOnlyOptions refuses microvm-only options (sandbox.sudo, --docker,
// --keep-system) on weaker walls and --image on unwalled sessions (spec 7.5,
// 9.1, 17.10, decision 0061).
func checkMicroVMOnlyOptions(a NewArgs) error {
	if a.Wall == "microvm" {
		return nil
	}
	wallName := a.Wall
	if wallName == "" {
		wallName = "none"
	}
	if a.Sudo {
		return UserError("sudo_wall",
			"sandbox.sudo needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or turn sandbox.sudo off in config.toml.")
	}
	if a.Docker {
		return UserError("docker_wall",
			"--docker needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or omit --docker.")
	}
	if a.KeepSystem {
		return UserError("keep_system_wall",
			"--keep-system needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or omit --keep-system.")
	}
	if a.Image != "" && a.Wall != "gvisor" && a.Wall != "process" {
		return UserError("image_wall",
			"--image needs a sandbox wall, and this session runs at "+wallName,
			"Use --wall process, --wall gvisor or --wall microvm, or omit --image.")
	}
	return nil
}

// buildSessionPolicyTOML serialises flat walledSettings through the canonical
// grant layer merger and egress TOML encoder.
func buildSessionPolicyTOML(preset string, ws walledSettings) string {
	layer := layerFromWalledSettings(api.LayerAll, preset, ws, nil)
	pol, err := grant.Merge([]api.Layer{layer}, grant.MergeOptions{})
	if err != nil {
		pol = &api.Policy{
			Sandbox: *layer.Sandbox,
			Network: *layer.Network,
		}
		if layer.Classifier != nil {
			pol.Classifier = *layer.Classifier
		}
	}
	return grant.BuildEgressTOML(pol, "", "")
}
