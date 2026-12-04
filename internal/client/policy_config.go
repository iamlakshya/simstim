package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	tomlv2 "github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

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
	ruleID = api.PolicyRuleID(layerKind, layerName, action, door, target, "")
	if !added {
		return ruleID, false, nil
	}
	netTbl[key] = list
	if err := saveConfigMap(ctx, doc); err != nil {
		return "", false, err
	}
	return ruleID, true, nil
}

func validateConfigPolicyRule(action, door, target string) (key, canonical string, err error) {
	switch door {
	case api.DefaultPolicyDoor:
		chk, cerr := grant.CheckDoorTarget(door, target, action == "deny", false)
		if cerr != nil {
			return "", "", targetErrToUser(cerr)
		}
		return action, chk.Canonical, nil
	case string(api.DoorPush):
		if action != "allow" {
			return "", "", &UserError{
				Msg:  "push grants are refused by default in config layers",
				Hint: fmt.Sprintf("Remove an existing push rule with %s policy rm %s.", brand.Name, ShellWord(target)),
				Code: "bad_value",
				Kind: KindUsage,
			}
		}
		_, _, canonPush, perr := api.NormalizePushRepo(target)
		if perr != nil {
			return "", "", &UserError{
				Msg:  perr.Error(),
				Hint: "Pass a repository such as github.com/owner/repo.",
				Code: "bad_rule",
				Kind: KindUsage,
			}
		}
		return "push", canonPush, nil
	default:
		return "", "", &UserError{
			Msg:  fmt.Sprintf("unsupported policy door %q", door),
			Hint: "Use net or push.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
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
		return "", ruleNotFoundError(idOrTarget, layerKind, layerName)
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
		if matchIdx := slices.Index(list, want); matchIdx >= 0 {
			return removeIndexFromList(f.key, list, matchIdx)
		}
	}
	if matchField, matchList, matchIdx, ok := findUniquePolicyRuleIDMatch(netTbl, fields, layerKind, layerName, want); ok {
		return removeIndexFromList(matchField, matchList, matchIdx)
	}
	for _, f := range fields {
		list := stringSliceFromAny(netTbl[f.key])
		for i, entry := range list {
			if policyRuleEntryFuzzyMatches(f.door, entry, want, normPush, pushErr == nil) {
				return removeIndexFromList(f.key, list, i)
			}
		}
	}
	return "", nil, "", false
}

func removeIndexFromList(key string, list []string, idx int) (string, []string, string, bool) {
	out := make([]string, 0, len(list)-1)
	out = append(out, list[:idx]...)
	out = append(out, list[idx+1:]...)
	return key, out, list[idx], true
}

func findUniquePolicyRuleIDMatch(netTbl map[string]any, fields []struct{ key, action, door string }, layerKind, layerName, want string) (string, []string, int, bool) {
	var (
		matchField string
		matchList  []string
		matchIdx   = -1
		matches    int
	)
	for _, f := range fields {
		list := stringSliceFromAny(netTbl[f.key])
		for i, entry := range list {
			fullID := api.PolicyRuleFullID(layerKind, layerName, f.action, f.door, entry, "")
			if api.PolicyRuleIDMatches(fullID, want) {
				matches++
				if matches > 1 {
					return "", nil, -1, false
				}
				matchField = f.key
				matchList = list
				matchIdx = i
			}
		}
	}
	return matchField, matchList, matchIdx, matches == 1
}

func policyRuleEntryFuzzyMatches(door, entry, want, normPush string, hasNormPush bool) bool {
	if door == string(api.DoorPush) {
		if !hasNormPush {
			return false
		}
		_, _, canonEntry, cerr := api.NormalizePushRepo(entry)
		return cerr == nil && canonEntry == normPush
	}
	return strings.EqualFold(entry, want)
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
