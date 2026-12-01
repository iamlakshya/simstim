package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

func (c *Conn) needPolicy() error {
	if c.HasFeature(api.FeaturePolicy) {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old for policy commands",
		Hint: brand.Name + " host upgrade " + c.Host.Name,
		Code: "wall_helper_old",
	}
}

// PolicyList returns a running session's effective network policy and currently
// open held requests.
func (c *Conn) PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyLs, api.PolicyListArgs{ID: id}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// PolicyCheck asks the session's egress process on the host which rule and
// layer decide a target (including the host's own interface addresses).
// On older helpers without policy.check it returns supported=false so the
// caller can fall back to PolicyList.
func (c *Conn) PolicyCheck(ctx context.Context, a api.PolicyCheckArgs) (dec api.PolicyDecision, supported bool, err error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicyDecision{}, false, err
	}
	if !c.HasFeature(api.FeaturePolicyCheck) {
		return api.PolicyDecision{}, false, nil
	}
	if err := c.Call(ctx, api.OpPolicyCheck, a, &dec); err != nil {
		return api.PolicyDecision{}, true, err
	}
	return dec, true, nil
}

// PolicyAdd adds a live allow or deny rule to a running session.
func (c *Conn) PolicyAdd(ctx context.Context, a api.PolicyAddArgs) (api.PolicyRuleResult, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicyRuleResult{}, err
	}
	var out api.PolicyRuleResult
	if err := c.Call(ctx, api.OpPolicyAdd, a, &out); err != nil {
		return api.PolicyRuleResult{}, err
	}
	return out, nil
}

// PolicyRemove removes a session rule by its ID or target string.
func (c *Conn) PolicyRemove(ctx context.Context, id, target string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyRm, api.PolicyRemoveArgs{ID: id, Target: target}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// PolicyRefuse refuses one open held network request by its opaque ID.
func (c *Conn) PolicyRefuse(ctx context.Context, id, holdID string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyRefuse, api.PolicyRefuseArgs{ID: id, HoldID: holdID}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// AnswerHold answers one open held network request ("once", "session" or "deny").
func (c *Conn) AnswerHold(ctx context.Context, id, holdID, action string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpHoldAnswer, api.HoldAnswerArgs{ID: id, HoldID: holdID, Action: action}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// CheckGrantTarget validates a network grant target using the public suffix and
// IDNA rules (isolation spec 7.2, 9.3). Shared-suffix wildcards and unconfirmed
// IDNs fail with KindRefused (exit code 5).
func CheckGrantTarget(raw string, opts grant.CheckOptions) (string, error) {
	target, err := grant.CheckTarget(raw, opts)
	if err == nil {
		return target, nil
	}
	var ce *grant.CheckError
	if errors.As(err, &ce) {
		kind := KindUsage
		if ce.Code == grant.CodeWildcard || ce.Code == grant.CodeIDN {
			kind = KindRefused
		}
		return "", &UserError{
			Msg:  ce.Msg,
			Hint: ce.Hint,
			Code: ce.Code,
			Kind: kind,
		}
	}
	return "", &UserError{
		Msg:  err.Error(),
		Hint: "Pass a host such as api.example.com or api.example.com:443.",
		Code: grant.CodeInvalid,
		Kind: KindUsage,
	}
}

// AddConfigPolicyRule writes a network allow or deny target into config.toml
// for layerKind ("all", "repo" or "profile") under an exclusive file lock.
func AddConfigPolicyRule(ctx context.Context, layerKind, layerName, action, target string) (ruleID string, added bool, err error) {
	return AddConfigPolicyDoorRule(ctx, layerKind, layerName, action, api.DefaultPolicyDoor, target)
}

// AddConfigPolicyDoorRule writes a policy rule for door ("net" or "push") into
// config.toml for layerKind ("all", "repo" or "profile") under an exclusive
// file lock.
func AddConfigPolicyDoorRule(ctx context.Context, layerKind, layerName, action, door, target string) (ruleID string, added bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, stoppedBefore("save the policy", err)
	}
	if action != "allow" && action != "deny" {
		return "", false, &UserError{
			Msg:  fmt.Sprintf("unsupported policy action %q", action),
			Hint: "Use allow or deny.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	key, target, err := validateConfigPolicyRule(action, door, target)
	if err != nil {
		return "", false, err
	}
	unlock, err := lockConfigFile(ctx)
	if err != nil {
		return "", false, err
	}
	defer unlock()

	doc, s, err := storeFromContext(ctx).loadConfigMapStrictWithSettings()
	if err != nil {
		return "", false, err
	}
	if err := CheckConfigLayerLock(s, nil, api.LayerKind(layerKind), layerName, action, door, target); err != nil {
		return "", false, err
	}
	netTbl, err := ensureLayerNetworkTable(doc, layerKind, layerName)
	if err != nil {
		return "", false, err
	}
	list := stringSliceFromAny(netTbl[key])
	if !slices.Contains(list, target) {
		list = append(list, target)
		added = true
	}
	netTbl[key] = list
	if err := saveConfigMap(ctx, doc); err != nil {
		return "", false, err
	}
	return api.PolicyRuleID(layerKind, layerName, action, door, target, ""), added, nil
}

// RemoveConfigPolicyRule removes a network or push rule matching idOrTarget
// from the named config.toml layer ("all", "repo" or "profile"). When dryRun is
// true, it validates the lookup without taking the lock or modifying config.toml.
func RemoveConfigPolicyRule(ctx context.Context, layerKind, layerName, idOrTarget string, dryRun bool) (removedTarget string, err error) {
	if err := ctx.Err(); err != nil {
		return "", stoppedBefore("save the policy", err)
	}
	if !dryRun {
		unlock, err := lockConfigFile(ctx)
		if err != nil {
			return "", err
		}
		defer unlock()
	}

	doc, _, err := storeFromContext(ctx).loadConfigMapStrictWithSettings()
	if err != nil {
		return "", err
	}
	netTbl, ok := findLayerNetworkTable(doc, layerKind, layerName)
	if !ok {
		return "", &UserError{
			Msg:  fmt.Sprintf("no rule matching %q in %s", idOrTarget, formatLayerLabel(layerKind, layerName)),
			Hint: brand.Name + " policy ls",
			Code: "rule_not_found",
			Kind: KindNotFound,
		}
	}
	key, out, removedTarget, ok := matchConfigPolicyRuleRemoval(netTbl, layerKind, layerName, idOrTarget)
	if !ok {
		return "", ruleNotFoundError(idOrTarget, layerKind, layerName)
	}
	if dryRun {
		return removedTarget, nil
	}
	if len(out) == 0 {
		delete(netTbl, key)
	} else {
		netTbl[key] = out
	}
	if err := saveConfigMap(ctx, doc); err != nil {
		return "", err
	}
	return removedTarget, nil
}

func ruleNotFoundError(idOrTarget, layerKind, layerName string) *UserError {
	return &UserError{
		Msg:  fmt.Sprintf("no rule matching %q in %s", idOrTarget, formatLayerLabel(layerKind, layerName)),
		Hint: brand.Name + " policy ls",
		Code: "rule_not_found",
		Kind: KindNotFound,
	}
}

func matchConfigPolicyRuleRemoval(netTbl map[string]any, layerKind, layerName, idOrTarget string) (fieldKey string, remaining []string, removed string, found bool) {
	want := strings.TrimSpace(idOrTarget)
	_, _, normPush, pushErr := api.NormalizePushRepo(want)
	fields := []struct {
		key, action, door string
	}{
		{"allow", "allow", api.DefaultPolicyDoor},
		{"deny", "deny", api.DefaultPolicyDoor},
		{"push", "allow", string(api.DoorPush)},
	}
	for _, f := range fields {
		list := stringSliceFromAny(netTbl[f.key])
		out := make([]string, 0, len(list))
		for _, entry := range list {
			if removed == "" && policyRuleEntryMatches(layerKind, layerName, f.action, f.door, entry, want, normPush, pushErr == nil) {
				removed = entry
				continue
			}
			out = append(out, entry)
		}
		if removed != "" {
			return f.key, out, removed, true
		}
	}
	return "", nil, "", false
}

func policyRuleEntryMatches(layerKind, layerName, action, door, entry, want, normPush string, hasNormPush bool) bool {
	id := api.PolicyRuleID(layerKind, layerName, action, door, entry, "")
	if entry == want || strings.EqualFold(entry, want) || id == want {
		return true
	}
	if door == string(api.DoorPush) && hasNormPush {
		if _, _, canonEntry, cerr := api.NormalizePushRepo(entry); cerr == nil && strings.EqualFold(canonEntry, normPush) {
			return true
		}
	}
	return false
}

// RepoOrigin returns the canonical origin name (host/owner/repo, without scheme
// or .git) for the git repository containing dir.
func RepoOrigin(ctx context.Context, dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return "", &UserError{
			Msg:  "this folder has no git origin remote",
			Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "no_repo_origin",
			Kind: KindUsage,
		}
	}
	norm := NormalizeRepoOrigin(string(out))
	if norm == "" {
		return "", &UserError{
			Msg:  fmt.Sprintf("cannot read repository name from origin %q", strings.TrimSpace(string(out))),
			Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "no_repo_origin",
			Kind: KindUsage,
		}
	}
	return norm, nil
}

// NormalizeRepoOrigin strips scheme, userinfo, scp colon and .git suffix from a
// git remote URL so it matches [repos."<name>"] keys in config.toml.
func NormalizeRepoOrigin(raw string) string {
	return api.NormalizeRepoOrigin(raw)
}

func lockConfigFile(ctx context.Context) (func(), error) {
	return lockConfigFileFor(ctx, "save the policy")
}

func lockConfigFileFor(ctx context.Context, what string) (func(), error) {
	st := storeFromContext(ctx)
	cfgDir := st.ConfigDir()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return nil, fmt.Errorf("make %s: %w", cfgDir, err)
	}
	unlock, err := lockPathContext(ctx, st.SettingsPath()+".lock", 5*time.Second, true)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, stoppedBefore(what, err)
		}
		return nil, fmt.Errorf("lock config.toml: %w", err)
	}
	return unlock, nil
}

func loadConfigMapStrict() (map[string]any, error) {
	doc, _, err := DefaultStore().loadConfigMapStrictWithSettings()
	return doc, err
}

func (st *Store) loadConfigMapStrictWithSettings() (map[string]any, Settings, error) {
	p := st.SettingsPath()
	b, exists, err := ReadConfigFile(p)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return nil, Settings{}, readErrToUser(re)
		}
		return nil, Settings{}, fmt.Errorf("read %s: %w", p, err)
	}
	if !exists {
		return map[string]any{}, Settings{}, nil
	}
	// Ensure config.toml parses cleanly before mutating it (spec 8.2 rule 4).
	var check Settings
	ins, err := DecodeConfigLoose(p, b, &check)
	if err != nil {
		var re *ConfigReadError
		if errors.As(err, &re) {
			return nil, Settings{}, readErrToUser(re)
		}
		return nil, Settings{}, tomlError(p, err)
	}
	if len(ins.Aliases) > 0 {
		return nil, Settings{}, aliasError(p, ins.Aliases[0])
	}
	doc := map[string]any{}
	if err := tomlv2.Unmarshal(b, &doc); err != nil {
		return nil, Settings{}, tomlError(p, err)
	}
	return doc, check, nil
}

func saveConfigMap(ctx context.Context, doc map[string]any) error {
	return saveConfigMapFor(ctx, doc, "save the policy")
}

func saveConfigMapFor(ctx context.Context, doc map[string]any, what string) error {
	if err := ctx.Err(); err != nil {
		return stoppedBefore(what, err)
	}
	var buf bytes.Buffer
	if err := tomlv2.NewEncoder(&buf).Encode(doc); err != nil {
		return fmt.Errorf("save config.toml: %w", err)
	}
	if err := writePrivateAtomicContext(ctx, storeFromContext(ctx).SettingsPath(), buf.Bytes()); err != nil {
		if ctx.Err() != nil {
			return stoppedBefore(what, ctx.Err())
		}
		return fmt.Errorf("save config.toml: %w", err)
	}
	return nil
}

func ensureSubTable(parent map[string]any, key string) map[string]any {
	if cur, ok := parent[key].(map[string]any); ok {
		return cur
	}
	child := map[string]any{}
	parent[key] = child
	return child
}

func ensureLayerNetworkTable(doc map[string]any, layerKind, layerName string) (map[string]any, error) {
	switch layerKind {
	case "all":
		return ensureSubTable(doc, "network"), nil
	case "repo":
		if strings.TrimSpace(layerName) == "" {
			return nil, &UserError{Msg: "repository name is empty", Hint: "Pass --repo <host>/<owner>/<repo>.", Code: "bad_value", Kind: KindUsage}
		}
		repos := ensureSubTable(doc, "repos")
		repoTbl := ensureSubTable(repos, layerName)
		return ensureSubTable(repoTbl, "network"), nil
	case "profile":
		if strings.TrimSpace(layerName) == "" {
			return nil, &UserError{Msg: "profile name is empty", Hint: "Pass --profile <name>.", Code: "bad_value", Kind: KindUsage}
		}
		profiles := ensureSubTable(doc, "profiles")
		profTbl := ensureSubTable(profiles, layerName)
		return ensureSubTable(profTbl, "network"), nil
	default:
		return nil, &UserError{
			Msg:  fmt.Sprintf("unsupported config policy layer %q", layerKind),
			Hint: "Use --in, --repo, --profile or --all.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
}

func findLayerNetworkTable(doc map[string]any, layerKind, layerName string) (map[string]any, bool) {
	switch layerKind {
	case "all":
		m, ok := doc["network"].(map[string]any)
		return m, ok
	case "repo":
		repos, ok := doc["repos"].(map[string]any)
		if !ok {
			return nil, false
		}
		repoTbl, ok := repos[layerName].(map[string]any)
		if !ok {
			return nil, false
		}
		m, ok := repoTbl["network"].(map[string]any)
		return m, ok
	case "profile":
		profiles, ok := doc["profiles"].(map[string]any)
		if !ok {
			return nil, false
		}
		profTbl, ok := profiles[layerName].(map[string]any)
		if !ok {
			return nil, false
		}
		m, ok := profTbl["network"].(map[string]any)
		return m, ok
	default:
		return nil, false
	}
}

func stringSliceFromAny(v any) []string {
	switch x := v.(type) {
	case []string:
		return slices.Clone(x)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func formatLayerLabel(kind, name string) string {
	if name == "" {
		return kind
	}
	return kind + ":" + name
}
