package engine

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

type networkPolicyFields struct {
	Unknown       string
	Hold          string
	AskOpen       string
	MinReleaseAge string
	ModelBudget   *int64
	UploadBudget  string
	Allow         []string
	Deny          []string
	Push          []string
	ModelTools    map[string][]string
}

func validatePackageSettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	out = append(out, validateNetworkPolicySettings(abbrev, s, ins)...)
	if v := s.Images.Fetch; v != "" {
		if _, err := api.ParseImagesFetch(v); err != nil {
			pos := ins.Pos("images", "fetch")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`images.fetch must be "auto", "host" or "laptop", not %q`, v),
				Suggestions: suggestStrings(v, []string{api.ImagesFetchAuto, api.ImagesFetchHost, api.ImagesFetchLaptop}),
			})
		}
	}
	return out
}

func validateNetworkUnknownValue(abbrev, v string, pos client.ConfigPos) []ConfigFinding {
	if v == "" {
		return nil
	}
	if _, err := api.ParseNetworkUnknown(v); err != nil {
		return []ConfigFinding{{
			Path:        abbrev,
			Line:        pos.Line,
			Column:      pos.Column,
			Severity:    "error",
			Code:        "network_unknown_invalid",
			Message:     strings.TrimSuffix(api.NetworkUnknownMessage(v), "."),
			Suggestions: suggestStrings(v, []string{"ask", "deny", "allow", "classify"}),
		}}
	}
	return nil
}

func validateNetworkHoldValue(abbrev, v string, pos client.ConfigPos) []ConfigFinding {
	if v == "" {
		return nil
	}
	if _, _, err := api.ParseNetworkHold(v); err != nil {
		return []ConfigFinding{{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "network_hold_invalid",
			Message:  strings.TrimSuffix(api.NetworkHoldMessage(v), "."),
		}}
	}
	return nil
}

func validateNetworkAskOpenValue(abbrev, v string, pos client.ConfigPos) []ConfigFinding {
	if v == "" {
		return nil
	}
	if _, _, err := api.ParseNetworkAskOpen(v); err != nil {
		return []ConfigFinding{{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "network_ask_open_invalid",
			Message:  strings.TrimSuffix(api.NetworkAskOpenMessage(v), "."),
		}}
	}
	return nil
}

func validateNetworkPolicyFields(abbrev string, nw networkPolicyFields, posFor func(keys ...string) client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	out = append(out, validateNetworkUnknownValue(abbrev, nw.Unknown, posFor("unknown"))...)
	out = append(out, validateNetworkHoldValue(abbrev, nw.Hold, posFor("hold"))...)
	out = append(out, validateNetworkAskOpenValue(abbrev, nw.AskOpen, posFor("ask_open"))...)
	var mb int64
	if nw.ModelBudget != nil {
		mb = *nw.ModelBudget
	}
	out = append(out, validateNetworkBudgetsAndAge(abbrev, nw.MinReleaseAge, mb, nw.UploadBudget, func(key string) client.ConfigPos {
		return posFor(key)
	})...)
	out = append(out, validateNetworkList(abbrev, nw.Allow, false, posFor("allow"))...)
	out = append(out, validateNetworkList(abbrev, nw.Deny, true, posFor("deny"))...)
	out = append(out, validatePushList(abbrev, nw.Push, posFor("push"))...)
	out = append(out, validateModelTools(abbrev, nw.ModelTools, func(host string) client.ConfigPos {
		return posFor("model_tools", host)
	})...)
	return out
}

func validateNetworkList(abbrev string, list []string, isDeny bool, pos client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	for _, raw := range list {
		if _, err := grant.CheckTarget(raw, grant.CheckOptions{AllowIDN: true, IsDeny: isDeny}); err != nil {
			code := "bad_value"
			var ce *grant.CheckError
			if errors.As(err, &ce) && ce.Code != "" {
				code = ce.Code
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     code,
				Message:  strings.TrimSuffix(err.Error(), "."),
			})
		}
	}
	return out
}

func validatePolicyLayers(abbrev, section string, s client.Settings, layers map[string]client.PolicyLayer, baseCls api.ClassifierConfig, ins *client.TOMLInspection) []ConfigFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for k := range layers {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []ConfigFinding
	for _, name := range names {
		l := layers[name]
		out = append(out, validateNetworkPolicyFields(abbrev, networkPolicyFields{
			Unknown:       l.Network.Unknown,
			Hold:          l.Network.Hold,
			AskOpen:       l.Network.AskOpen,
			MinReleaseAge: l.Network.MinReleaseAge,
			ModelBudget:   l.Network.ModelBudget,
			UploadBudget:  l.Network.UploadBudget,
			Allow:         l.Network.Allow,
			Deny:          l.Network.Deny,
			Push:          l.Network.Push,
			ModelTools:    l.Network.ModelTools,
		}, func(keys ...string) client.ConfigPos {
			return ins.Pos(append([]string{section, name, "network"}, keys...)...)
		})...)
		posFor := func(key string) client.ConfigPos {
			return ins.Pos(section, name, "classifier", key)
		}
		localCls := client.ClassifierSettingsToAPI(l.Classifier)
		fieldFindings := validateClassifierFields(abbrev, localCls, posFor)
		out = append(out, fieldFindings...)
		if len(fieldFindings) == 0 {
			effCls, effUnknown := effectiveLayerClassifierForCheck(s, section, name, l, baseCls, localCls)
			out = append(out, validateClassifierCompleteness(abbrev, effCls, effUnknown, posFor)...)
		}
	}
	return out
}

func effectiveLayerClassifierForCheck(
	s client.Settings,
	section, name string,
	l client.PolicyLayer,
	baseCls, localCls api.ClassifierConfig,
) (api.ClassifierConfig, string) {
	sNoLock := s
	sNoLock.Lock = nil
	var (
		layers  []api.Layer
		matched []string
		err     error
	)
	switch section {
	case "profiles":
		layers, _, _, err = client.BuildConfigLayers(sNoLock, nil, "", name, nil)
	case "repos":
		layers, _, matched, err = client.BuildConfigLayers(sNoLock, nil, name, "", nil)
		if err != nil {
			// A broken sandbox.profile is reported by validatePolicyLayerRules;
			// strip unknown profile references so repo inheritance still resolves.
			sNoLock.Sandbox.Profile = ""
			if len(sNoLock.Repos) > 0 {
				reposCopy := make(map[string]client.PolicyLayer, len(sNoLock.Repos))
				for k, v := range sNoLock.Repos {
					v.Sandbox.Profile = ""
					reposCopy[k] = v
				}
				sNoLock.Repos = reposCopy
			}
			layers, _, matched, err = client.BuildConfigLayers(sNoLock, nil, name, "", nil)
		}
		if err == nil && !slices.Contains(matched, name) {
			err = errors.New("repo pattern did not match self")
		}
	default:
		err = errors.New("unknown policy layer section")
	}
	if err == nil {
		if pol, merr := grant.Merge(layers, grant.MergeOptions{Downgrade: true}); merr == nil {
			return layerClassifierToConfig(pol.Classifier), pol.Network.Unknown
		}
	}
	effUnknown := l.Network.Unknown
	if effUnknown == "" {
		effUnknown = s.Network.Unknown
	}
	return client.MergeClassifierConfig(baseCls, localCls), effUnknown
}

func validateNetworkBudgetsAndAge(abbrev, minAge string, modelBudget int64, uploadBudget string, posFor func(string) client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	if minAge != "" {
		if _, _, err := api.ParseMinReleaseAge(minAge); err != nil {
			pos := posFor("min_release_age")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "release_age_invalid",
				Message:  strings.TrimSuffix(api.ReleaseAgeMessage(minAge), "."),
			})
		}
	}
	if modelBudget < 0 {
		pos := posFor("model_budget")
		out = append(out, ConfigFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "model_budget_invalid",
			Message:  strings.TrimSuffix(api.ModelBudgetMessage(modelBudget), "."),
		})
	}
	if uploadBudget != "" {
		if _, _, err := api.ParseUploadBudget(uploadBudget); err != nil {
			pos := posFor("upload_budget")
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "upload_budget_invalid",
				Message:  strings.TrimSuffix(api.UploadBudgetMessage(uploadBudget), "."),
			})
		}
	}
	return out
}

func validatePushList(abbrev string, list []string, pos client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	for _, raw := range list {
		if _, _, _, err := api.NormalizePushRepo(raw); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "network_push_invalid",
				Message:  msg,
			})
		}
	}
	return out
}

func validateModelTools(abbrev string, m map[string][]string, posFor func(host string) client.ConfigPos) []ConfigFinding {
	if len(m) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	known := api.ModelToolGrantNames()
	var out []ConfigFinding
	for _, host := range hosts {
		pos := posFor(host)
		if _, err := api.NormalizeModelToolHost(host); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, ConfigFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "model_tools_invalid",
				Message:  msg,
			})
			continue
		}
		for _, tool := range m[host] {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				out = append(out, ConfigFinding{
					Path:        abbrev,
					Line:        pos.Line,
					Column:      pos.Column,
					Severity:    "error",
					Code:        "model_tools_invalid",
					Message:     fmt.Sprintf("unknown model tool grant %q in network.model_tools for %q", tool, host),
					Suggestions: suggestStrings(name, known),
				})
			}
		}
	}
	return out
}

func validateNetworkPolicySettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	out := validateNetworkPolicyFields(abbrev, networkPolicyFields{
		Unknown:       s.Network.Unknown,
		Hold:          s.Network.Hold,
		AskOpen:       s.Network.AskOpen,
		MinReleaseAge: s.Network.MinReleaseAge,
		ModelBudget:   s.Network.ModelBudget,
		UploadBudget:  s.Network.UploadBudget,
		Allow:         s.Network.Allow,
		Deny:          s.Network.Deny,
		Push:          s.Network.Push,
		ModelTools:    s.Network.ModelTools,
	}, func(keys ...string) client.ConfigPos {
		return ins.Pos(append([]string{"network"}, keys...)...)
	})
	baseCls := client.SettingsClassifier(s)
	out = append(out, validateClassifierSettings(abbrev, api.ClassifierConfig{}, baseCls, s.Network.Unknown, func(key string) client.ConfigPos {
		return ins.Pos("classifier", key)
	})...)
	out = append(out, validatePolicyLayers(abbrev, "profiles", s, s.Profiles, baseCls, ins)...)
	out = append(out, validatePolicyLayers(abbrev, "repos", s, s.Repos, baseCls, ins)...)
	return out
}
