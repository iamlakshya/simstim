package client

import (
	"context"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// CheckCacheRules validates a layer's sandbox.caches rules and returns a
// UserError with code "cache_path_invalid" when any rule is invalid or refused.
func CheckCacheRules(rules []string) error {
	if err := sandbox.ValidateCacheRules(rules); err != nil {
		msg, hint := splitCacheError(err.Error())
		return &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	return nil
}

// ResolveCacheConfig merges built-in defaults, config.toml, hosts.toml and any
// session overrides into the effective keep flag and ordered rule list.
func ResolveCacheConfig(s Settings, h Host, sessionKeep *bool, sessionRules []string) (keep bool, rules []string, err error) {
	keep = true
	if s.Sandbox.KeepCaches != nil {
		keep = *s.Sandbox.KeepCaches
	}
	if h.Sandbox != nil && h.Sandbox.KeepCaches != nil {
		keep = *h.Sandbox.KeepCaches
	}
	if sessionKeep != nil {
		keep = *sessionKeep
	}

	var hostRules []string
	if h.Sandbox != nil {
		hostRules = h.Sandbox.Caches
	}
	merged := make([]string, 0, len(s.Sandbox.Caches)+len(hostRules)+len(sessionRules))
	merged = append(merged, s.Sandbox.Caches...)
	merged = append(merged, hostRules...)
	merged = append(merged, sessionRules...)
	if err := CheckCacheRules(merged); err != nil {
		return false, nil, err
	}
	if _, err := sandbox.ResolveCaches(keep, merged); err != nil {
		msg, hint := splitCacheError(err.Error())
		return false, nil, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	return keep, slices.Clone(merged), nil
}

// ResolveCacheConfigFromLayers resolves keep_caches and sandbox.caches from a
// prepared canonical layer stack without re-prepending broader config.toml or
// hosts.toml layers. Earlier additions cancelled by a later "!path" are dropped
// while removals of built-in default caches remain explicit for the host.
func ResolveCacheConfigFromLayers(layers []api.Layer, sessionKeep *bool, extraRules []string) (keep bool, rules []string, err error) {
	ordered := slices.Clone(layers)
	slices.SortStableFunc(ordered, func(a, b api.Layer) int {
		return grant.LayerOrder(a.Kind) - grant.LayerOrder(b.Kind)
	})

	keep = true
	var rawRules []string
	for _, l := range ordered {
		if l.Kind == api.LayerRepoFile || l.Kind == api.LayerLockdown || l.Sandbox == nil {
			continue
		}
		if l.Sandbox.KeepCaches != nil {
			keep = *l.Sandbox.KeepCaches
		}
		rawRules = append(rawRules, l.Sandbox.Caches...)
	}
	if sessionKeep != nil {
		keep = *sessionKeep
	}
	rawRules = append(rawRules, extraRules...)

	if err := CheckCacheRules(rawRules); err != nil {
		return false, nil, err
	}
	compacted, err := compactCacheRules(rawRules)
	if err != nil {
		msg, hint := splitCacheError(err.Error())
		return false, nil, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	if _, err := sandbox.ResolveCaches(keep, compacted); err != nil {
		msg, hint := splitCacheError(err.Error())
		return false, nil, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	return keep, compacted, nil
}

// compactCacheRules collapses ordered add/remove cache rules against the
// built-in defaults so cancelled non-default additions disappear while removals
// of built-in defaults survive to the host's sandbox.ResolveCaches call.
func compactCacheRules(rules []string) ([]string, error) {
	defaultPaths, err := sandbox.DefaultCachePaths()
	if err != nil {
		return nil, err
	}
	isDefault := make(map[string]bool, len(defaultPaths))
	for _, p := range defaultPaths {
		isDefault[p] = true
	}
	droppedDefaults := map[string]bool{}
	var adds []string
	for _, raw := range rules {
		clean, drop, err := sandbox.ParseCacheRule(raw)
		if err != nil {
			return nil, err
		}
		if drop {
			adds = slices.DeleteFunc(adds, func(p string) bool { return p == clean })
			if isDefault[clean] {
				droppedDefaults[clean] = true
			}
			continue
		}
		delete(droppedDefaults, clean)
		if !isDefault[clean] && !slices.Contains(adds, clean) {
			adds = append(adds, clean)
		}
	}
	var out []string
	for _, p := range defaultPaths {
		if droppedDefaults[p] {
			out = append(out, "!"+p)
		}
	}
	out = append(out, adds...)
	return out, nil
}

// withCacheSettings fills and validates a walled session's kept-cache settings
// (spec 17.5). When a.Layers is already populated by the canonical layer stack,
// it resolves directly from those layers instead of reapplying global and host
// config. Unwalled sessions without explicit cache fields stay untouched for
// older helpers.
func (c *Conn) withCacheSettings(ctx context.Context, a NewArgs) (NewArgs, error) {
	walled := a.Wall != "" && a.Wall != "none"
	if !walled && a.KeepCaches == nil && len(a.Caches) == 0 {
		return a, nil
	}
	if len(a.Layers) > 0 {
		keep, rules, err := ResolveCacheConfigFromLayers(a.Layers, a.KeepCaches, a.Caches)
		if err != nil {
			return a, err
		}
		a.KeepCaches = boolPtr(keep)
		a.Caches = rules
		return a, nil
	}
	s, err := storeFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return a, err
	}
	keep, rules, err := ResolveCacheConfig(s, c.Host, a.KeepCaches, a.Caches)
	if err != nil {
		return a, err
	}
	a.KeepCaches = boolPtr(keep)
	a.Caches = rules
	return a, nil
}

func splitCacheError(raw string) (msg, hint string) {
	if before, after, ok := strings.Cut(raw, ". Try: "); ok {
		return before, after
	}
	return raw, "Check sandbox.caches in config.toml or hosts.toml."
}
