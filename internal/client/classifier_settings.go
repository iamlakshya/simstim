package client

import (
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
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
// [classifier] settings across global, repo and profile layers in config.toml.
func ResolveEffectiveClassifier(s Settings, profile, repo string) (unknown string, cfg api.ClassifierConfig) {
	unknown = s.Network.Unknown
	cfg = SettingsClassifier(s)
	effProfile := s.Sandbox.Profile
	if repo != "" {
		for _, pat := range MatchRepoSections(repo, s.Repos) {
			rl := s.Repos[pat]
			if rl.Network.Unknown != "" {
				unknown = rl.Network.Unknown
			}
			if rl.Sandbox.Profile != "" {
				effProfile = rl.Sandbox.Profile
			}
			cfg = MergeClassifierConfig(cfg, ClassifierSettingsToAPI(rl.Classifier))
		}
	}
	if profile != "" {
		effProfile = profile
	}
	if pl, ok := s.Profiles[effProfile]; effProfile != "" && ok {
		if pl.Network.Unknown != "" {
			unknown = pl.Network.Unknown
		}
		cfg = MergeClassifierConfig(cfg, ClassifierSettingsToAPI(pl.Classifier))
	}
	return unknown, cfg
}

func normalizeNetworkPush(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		pt, err := ParsePushTarget(entry)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, pt.Canonical) {
			out = append(out, pt.Canonical)
		}
	}
	return out, nil
}

func normalizeNetworkModelTools(raw map[string][]string) (map[string][]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make(map[string][]string, len(raw))
	for host, tools := range raw {
		nh, err := api.NormalizeModelToolHost(host)
		if err != nil {
			return nil, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "model_tools_invalid", Kind: KindUsage}
		}
		for _, tool := range tools {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				return nil, &UserError{
					Msg:  fmt.Sprintf("unknown model tool grant %q for %s", tool, nh),
					Hint: "Use web_fetch, web_search, code_execution, mcp, url_content or files.",
					Code: "model_tools_invalid",
					Kind: KindUsage,
				}
			}
			if !slices.Contains(out[nh], name) {
				out[nh] = append(out[nh], name)
			}
		}
	}
	return out, nil
}
