package client

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// CheckClassifierConfig validates a [classifier] configuration and returns a
// UserError with code "classifier_invalid" on invalid values (spec 7.8, 8.3).
func CheckClassifierConfig(c api.ClassifierConfig, requireComplete bool) (api.ClassifierConfig, error) {
	out, err := api.ValidateClassifierConfig(c, requireComplete)
	if err != nil {
		msg, hint := err.Error(), api.ClassifierJudgeHint
		if before, after, ok := strings.Cut(msg, ". Try: "); ok {
			msg, hint = before, after
		}
		return api.ClassifierConfig{}, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "classifier_invalid",
			Kind: KindUsage,
		}
	}
	return out, nil
}

// ClassifierSettingsToAPI converts a ClassifierSettings pointer into an
// api.ClassifierConfig.
func ClassifierSettingsToAPI(cl *ClassifierSettings) api.ClassifierConfig {
	if cl == nil {
		return api.ClassifierConfig{}
	}
	rate := 0
	if cl.Rate != nil {
		rate = *cl.Rate
	}
	return api.ClassifierConfig{
		Judge:      cl.Judge,
		Endpoint:   cl.Endpoint,
		Model:      cl.Model,
		Key:        cl.Key,
		Command:    cl.Command,
		Unsure:     cl.Unsure,
		MaxScope:   cl.MaxScope,
		Timeout:    cl.Timeout,
		Rate:       rate,
		RDAP:       cl.RDAP,
		Popularity: cl.Popularity,
	}
}

func layerClassifierToAPI(cl api.LayerClassifier) api.ClassifierConfig {
	rate := 0
	if cl.Rate != nil {
		rate = *cl.Rate
	}
	return api.ClassifierConfig{
		Judge:      cl.Judge,
		Endpoint:   cl.Endpoint,
		Model:      cl.Model,
		Key:        cl.Key,
		Command:    cl.Command,
		Unsure:     cl.Unsure,
		MaxScope:   cl.MaxScope,
		Timeout:    cl.Timeout,
		Rate:       rate,
		RDAP:       cl.RDAP,
		Popularity: cl.Popularity,
	}
}

// SettingsClassifier converts s.Classifier into an api.ClassifierConfig.
func SettingsClassifier(s Settings) api.ClassifierConfig {
	return ClassifierSettingsToAPI(&s.Classifier)
}

// MergeClassifierConfig overlays non-zero fields from over onto base.
func MergeClassifierConfig(base, over api.ClassifierConfig) api.ClassifierConfig {
	out := base
	if over.Judge != "" {
		out.Judge = over.Judge
	}
	if over.Endpoint != "" {
		out.Endpoint = over.Endpoint
	}
	if over.Model != "" {
		out.Model = over.Model
	}
	if over.Key != "" {
		out.Key = over.Key
	}
	if over.Command != "" {
		out.Command = over.Command
	}
	if over.Unsure != "" {
		out.Unsure = over.Unsure
	}
	if over.MaxScope != "" {
		out.MaxScope = over.MaxScope
	}
	if over.Timeout != "" {
		out.Timeout = over.Timeout
	}
	if over.Rate != 0 {
		out.Rate = over.Rate
	}
	if over.RDAP != nil {
		out.RDAP = over.RDAP
	}
	if over.Popularity != "" {
		out.Popularity = over.Popularity
	}
	return out
}

// ResolveEffectiveClassifier computes the effective network.unknown action and
// [classifier] settings across global, repo, profile and lock layers in
// config.toml using the canonical BuildConfigLayers and grant.Merge stack.
func ResolveEffectiveClassifier(s Settings, profile, repo string) (unknown string, cfg api.ClassifierConfig) {
	unknown, cfg, _ = ResolveEffectiveClassifierForHost(s, nil, profile, repo, nil)
	return unknown, cfg
}

// ResolveEffectiveClassifierForHost computes the effective network.unknown
// action and [classifier] settings across all, host, repo, profile, lock and
// optional --set session overrides using BuildConfigLayers and grant.Merge.
func ResolveEffectiveClassifierForHost(s Settings, h *Host, profile, repo string, sets []string) (unknown string, cfg api.ClassifierConfig, err error) {
	var sessionLayer *api.Layer
	if len(sets) > 0 {
		sl := &api.Layer{Kind: api.LayerSession}
		for _, expr := range sets {
			if err := ApplySetOverride(sl, expr); err != nil {
				return "", api.ClassifierConfig{}, err
			}
		}
		sessionLayer = sl
	}
	layers, _, _, err := BuildConfigLayers(s, h, repo, profile, sessionLayer)
	if err != nil {
		return "", api.ClassifierConfig{}, err
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{})
	if err != nil {
		if ple, ok := grant.IsPolicyLocked(err); ok {
			return "", api.ClassifierConfig{}, &UserError{Msg: ple.Message, Hint: ple.Hint, Code: "policy_locked", Kind: KindRefused}
		}
		return "", api.ClassifierConfig{}, err
	}
	if pol.ValueSources["network.unknown"] != "built-in" {
		unknown = pol.Network.Unknown
	}
	return unknown, layerClassifierToAPI(pol.Classifier), nil
}
