package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// HostRule is a parsed sandbox.host value from a session --set, profile or
// repository layer (isolation spec 18.2): one host name, an ordered list of
// host names, or "auto".
type HostRule struct {
	Auto  bool
	Hosts []string
}

// HostRuleError is returned by ParseHostRule with Code "wrong_type" or
// "bad_value" so config check and runtime callers report the same code.
type HostRuleError struct {
	Code string
	Msg  string
}

func (e *HostRuleError) Error() string { return e.Msg }

// ParseHostRule decodes raw from PolicySandbox.Host or --set sandbox.host.
// Returns ok=false when raw is nil or an empty string.
func ParseHostRule(raw any) (HostRule, bool, error) {
	if raw == nil {
		return HostRule{}, false, nil
	}
	switch v := raw.(type) {
	case string:
		return parseHostRuleString(v)
	case []string:
		return parseHostRuleList(v)
	case []any:
		return parseHostRuleAnyList(v)
	default:
		return HostRule{}, true, &HostRuleError{
			Code: "wrong_type",
			Msg:  `sandbox.host must be a host name, a list of host names, or "auto"`,
		}
	}
}

// HasHostRuleValue reports whether raw in a TOML struct field was set at all
// (used by config check to flag sandbox.host in disallowed layers even if empty).
func HasHostRuleValue(raw any) bool {
	if raw == nil {
		return false
	}
	switch v := raw.(type) {
	case []string:
		return v != nil
	case []any:
		return v != nil
	default:
		return true
	}
}

// HostRuleStrings converts a raw sandbox.host value to its canonical string
// list for api.LayerSandbox.Host ("auto" becomes []string{"auto"}).
func HostRuleStrings(raw any) []string {
	rule, ok, err := ParseHostRule(raw)
	if err != nil || !ok {
		return nil
	}
	if rule.Auto {
		return []string{HostAuto}
	}
	return slices.Clone(rule.Hosts)
}

func parseHostRuleString(raw string) (HostRule, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return HostRule{}, false, nil
	}
	if strings.EqualFold(s, HostAuto) {
		return HostRule{Auto: true}, true, nil
	}
	if !ValidHostName(s) {
		return HostRule{}, true, &HostRuleError{
			Code: "bad_value",
			Msg:  fmt.Sprintf("sandbox.host %q cannot name a host", raw),
		}
	}
	return HostRule{Hosts: []string{s}}, true, nil
}

func parseHostRuleAnyList(items []any) (HostRule, bool, error) {
	strs := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return HostRule{}, true, &HostRuleError{
				Code: "wrong_type",
				Msg:  "sandbox.host list entries must be host name strings",
			}
		}
		strs = append(strs, s)
	}
	return parseHostRuleList(strs)
}

func parseHostRuleList(items []string) (HostRule, bool, error) {
	if len(items) == 0 {
		return HostRule{}, true, &HostRuleError{
			Code: "bad_value",
			Msg:  "sandbox.host list cannot be empty",
		}
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if strings.EqualFold(s, HostAuto) {
			return HostRule{}, true, &HostRuleError{
				Code: "bad_value",
				Msg:  `sandbox.host cannot put "auto" in a list; use sandbox.host = "auto" alone`,
			}
		}
		if !ValidHostName(s) {
			return HostRule{}, true, &HostRuleError{
				Code: "bad_value",
				Msg:  fmt.Sprintf("sandbox.host %q cannot name a host", raw),
			}
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return HostRule{Hosts: out}, true, nil
}

// ValidateRepoPattern checks a [repos."<pattern>"] key (isolation spec 18.2).
// "*" is allowed only once, at the end right after "/".
func ValidateRepoPattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return errors.New("repository section name cannot be empty")
	}
	if !strings.Contains(p, "*") {
		return nil
	}
	if !strings.HasSuffix(p, "/*") {
		return fmt.Errorf(`repository pattern %q may use "*" only at the end after "/"`, pattern)
	}
	base := strings.TrimSuffix(p, "/*")
	if base == "" || strings.Contains(base, "*") {
		return fmt.Errorf(`repository pattern %q may use "*" only once at the end after "/"`, pattern)
	}
	return nil
}

func normalizeRepoPattern(pattern string) (norm string, isWild bool) {
	p := strings.TrimSpace(pattern)
	if base, ok := strings.CutSuffix(p, "/*"); ok {
		return api.NormalizeRepoOrigin(base), true
	}
	return api.NormalizeRepoOrigin(p), false
}

// MatchRepoPattern reports whether repo matches pattern (isolation spec 18.2).
// A pattern ending in "/*" matches its path and every path below it on a "/"
// boundary; host matching is lower-cased while path case is preserved.
func MatchRepoPattern(pattern, repo string) bool {
	if repo == "" || ValidateRepoPattern(pattern) != nil {
		return false
	}
	normPat, isWild := normalizeRepoPattern(pattern)
	if normPat == "" {
		return false
	}
	normRepo := api.NormalizeRepoOrigin(repo)
	if normRepo == "" {
		return false
	}
	if isWild {
		return normRepo == normPat || strings.HasPrefix(normRepo, normPat+"/")
	}
	return normRepo == normPat
}

// RepoLayerMatch is one matching [repos."<pattern>"] entry in precedence order.
type RepoLayerMatch struct {
	Pattern string
	Layer   PolicyLayer
}

// MatchingRepoSections returns every [repos."..."] section matching repo in
// isolation spec 18.2 order: "/*" patterns first from shortest to longest, and
// an exact match last so scalar values obey narrowest-wins while lists add up.
func MatchingRepoSections(repos map[string]PolicyLayer, repo string) []RepoLayerMatch {
	if len(repos) == 0 || strings.TrimSpace(repo) == "" {
		return nil
	}
	type scored struct {
		match  RepoLayerMatch
		isWild bool
		norm   string
	}
	var items []scored
	for pattern, layer := range repos {
		if MatchRepoPattern(pattern, repo) {
			norm, isWild := normalizeRepoPattern(pattern)
			items = append(items, scored{
				match:  RepoLayerMatch{Pattern: pattern, Layer: layer},
				isWild: isWild,
				norm:   norm,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].isWild != items[j].isWild {
			return items[i].isWild
		}
		if len(items[i].norm) != len(items[j].norm) {
			return len(items[i].norm) < len(items[j].norm)
		}
		return items[i].match.Pattern < items[j].match.Pattern
	})
	out := make([]RepoLayerMatch, len(items))
	for i, it := range items {
		out[i] = it.match
	}
	return out
}

// MatchedHostRule records the winning sandbox.host rule and which layer set it.
type MatchedHostRule struct {
	Rule       HostRule
	SourceKind string // "set", "profile" or "repo"
	Label      string // e.g. "--set", "profile review", "github.com/acme/*"
}

// FromPhrase formats the human attribution phrase for a host picked by r, such
// as "from the rule for github.com/acme/*" or "from profile review".
func (r MatchedHostRule) FromPhrase() string {
	if r.SourceKind == "repo" {
		return "from the rule for " + r.Label
	}
	return "from " + r.Label
}

// EffectiveProfile returns the active profile name after merging config.toml's
// [sandbox].profile, matching [repos."..."] layers in spec 18.2 order, and any
// explicit --profile flag.
func EffectiveProfile(s Settings, repo, explicitProfile string) string {
	prof := strings.TrimSpace(s.Sandbox.Profile)
	for _, m := range MatchingRepoSections(s.Repos, repo) {
		if p := strings.TrimSpace(m.Layer.Sandbox.Profile); p != "" {
			prof = p
		}
	}
	if p := strings.TrimSpace(explicitProfile); p != "" {
		prof = p
	}
	return prof
}

// ResolveHostRule finds the winning sandbox.host rule from session --set,
// profile, and matching repository sections (isolation spec 18.2).
func ResolveHostRule(s Settings, repo, explicitProfile string, setHost any) (MatchedHostRule, bool, error) {
	if rule, ok, err := ParseHostRule(setHost); err != nil {
		return MatchedHostRule{}, false, ruleConfigError("--set sandbox.host", err)
	} else if ok {
		return MatchedHostRule{Rule: rule, SourceKind: "set", Label: "--set"}, true, nil
	}
	if matched, ok, err := profileHostRule(s, repo, explicitProfile); err != nil || ok {
		return matched, ok, err
	}
	return repoHostRule(s, repo)
}

func profileHostRule(s Settings, repo, explicitProfile string) (MatchedHostRule, bool, error) {
	prof := EffectiveProfile(s, repo, explicitProfile)
	if prof == "" {
		return MatchedHostRule{}, false, nil
	}
	pl, ok := s.Profiles[prof]
	if !ok {
		return MatchedHostRule{}, false, nil
	}
	rule, has, err := ParseHostRule(pl.Sandbox.Host)
	if err != nil {
		return MatchedHostRule{}, false, ruleConfigError("profile "+prof, err)
	}
	if !has {
		return MatchedHostRule{}, false, nil
	}
	return MatchedHostRule{Rule: rule, SourceKind: "profile", Label: "profile " + prof}, true, nil
}

func repoHostRule(s Settings, repo string) (MatchedHostRule, bool, error) {
	var matched MatchedHostRule
	found := false
	for _, m := range MatchingRepoSections(s.Repos, repo) {
		rule, has, err := ParseHostRule(m.Layer.Sandbox.Host)
		if err != nil {
			return MatchedHostRule{}, false, ruleConfigError(m.Pattern, err)
		}
		if has {
			matched = MatchedHostRule{Rule: rule, SourceKind: "repo", Label: m.Pattern}
			found = true
		}
	}
	return matched, found, nil
}

func ruleConfigError(label string, err error) error {
	return &UserError{
		Msg:  fmt.Sprintf("the rule for %s has an invalid sandbox.host: %s", label, err.Error()),
		Hint: configCheckHint(),
		Code: "bad_config",
		Kind: KindUsage,
	}
}

// HostUnknownRuleError builds the spec 18.8 error when a host rule names a
// host that is not saved in hosts.toml.
func HostUnknownRuleError(ruleLabel, hostName string) *UserError {
	return &UserError{
		Msg:  fmt.Sprintf("the rule for %s names %s, which is not a saved host", ruleLabel, hostName),
		Hint: fmt.Sprintf("Run %s host ls, fix the rule, then run %s config check.", brand.Name, brand.Name),
		Code: "host_unknown",
		Kind: KindUsage,
	}
}

// ResolveLaptopRepoOrigin returns the normalized origin remote of the laptop
// repository that picks a host rule: the first --seed folder when any --seed
// is given, or else cwd (isolation spec 18.2). A host --dir never picks a host.
// An absent repository or origin remote returns ("", nil); cancellation,
// timeouts and repository inspection failures return an error.
func ResolveLaptopRepoOrigin(ctx context.Context, seedDirs []string, cwd string) (string, error) {
	dir := cwd
	if len(seedDirs) > 0 {
		dir = seedDirs[0]
	}
	if strings.TrimSpace(dir) == "" {
		return "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	origin, _, absent, err := repoOriginDetailed(rctx, dir)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if absent {
		return "", nil
	}
	return origin, nil
}

// HostPassOver records one candidate host passed over in a sandbox.host list.
type HostPassOver struct {
	Host   string
	Reason string
}

// HostPassOverReason classifies an attempt error on one candidate in a
// sandbox.host list. Only recognised connectivity and admission refusals pass
// over to the next host; local, policy, secret, usage, cancel and unrecognised
// errors stop immediately so their real cause is preserved.
func HostPassOverReason(err error) (reason string, passOver bool) {
	if err == nil || errors.Is(err, context.Canceled) {
		return "", false
	}
	var ue *UserError
	if errors.As(err, &ue) {
		switch ue.Code {
		case api.CodeNoRoom:
			return "has no room", true
		case api.CodeDraining:
			return "is draining", true
		case api.CodeBusy:
			return "is busy", true
		case api.CodeLevelBelow, "wall_unavailable", "wall_setup":
			return "cannot run this wall level", true
		case "timeout", "closed", "offline", "unreachable", "host_unreachable",
			"host_stopped", "machine_gone", "start_timeout", "wake_timeout", "ssh_failed":
			return "is away", true
		default:
			return "", false
		}
	}
	if errors.Is(err, ErrUnreachable) || errors.Is(err, ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
		return "is away", true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return "is away", true
	}
	return "", false
}

// FormatPassOverNotice formats the notice printed when a sandbox.host list
// passes over one or more hosts before picking picked (isolation spec 18.2).
func FormatPassOverNotice(passed []HostPassOver, picked string) string {
	parts := make([]string, len(passed))
	for i, p := range passed {
		parts[i] = p.Host + " " + p.Reason
	}
	return joinEnglish(parts) + ", so " + picked + "."
}

// NoHostError builds the spec 18.8 error when every host in a sandbox.host
// list was passed over.
func NoHostError(ruleLabel string, passed []HostPassOver, hosts []Host) *UserError {
	parts := make([]string, len(passed))
	tried := make(map[string]bool, len(passed))
	for i, p := range passed {
		parts[i] = p.Host + " " + p.Reason
		tried[p.Host] = true
	}
	alt := "<host>"
	for _, h := range hosts {
		if !tried[h.Name] && ValidHostName(h.Name) {
			alt = ShellQuote(h.Name)
			break
		}
	}
	return &UserError{
		Msg:  fmt.Sprintf("no host in the rule for %s can take this session: %s", ruleLabel, joinEnglish(parts)),
		Hint: fmt.Sprintf("%s new %s (picks a host yourself)", brand.Name, alt),
		Code: "no_host",
		Kind: KindFailed,
	}
}
