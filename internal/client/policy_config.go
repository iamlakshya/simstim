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
	ids, n, err := AddConfigPolicyDoorRules(ctx, layerKind, layerName, action, door, []string{target})
	if err != nil {
		return "", false, err
	}
	return ids[0], n > 0, nil
}

// AddConfigPolicyDoorRules writes every target in targets for action and door
// ("net" or "push") into config.toml for layerKind ("all", "repo" or "profile")
// in a single atomic save under an exclusive file lock. If any target fails
// validation or [lock] checks, or saving fails, config.toml is left unchanged.
func AddConfigPolicyDoorRules(ctx context.Context, layerKind, layerName, action, door string, targets []string) (ruleIDs []string, added int, err error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, stoppedBefore("save the policy", err)
	}
	if action != "allow" && action != "deny" {
		return nil, 0, &UserError{
			Msg:  fmt.Sprintf("unsupported policy action %q", action),
			Hint: "Use allow or deny.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	if door != api.DefaultPolicyDoor && door != string(api.DoorPush) {
		return nil, 0, &UserError{
			Msg:  fmt.Sprintf("unsupported policy door %q", door),
			Hint: "Use net or push.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	if len(targets) == 0 {
		return nil, 0, nil
	}
	var key string
	canonical := make([]string, len(targets))
	for i, target := range targets {
		k, canon, verr := validateConfigPolicyRule(action, door, target)
		if verr != nil {
			return nil, 0, verr
		}
		key = k
		canonical[i] = canon
	}
	unlock, err := lockConfigFile(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer unlock()

	doc, s, err := storeFromContext(ctx).loadConfigMapStrictWithSettings()
	if err != nil {
		return nil, 0, err
	}
	for _, target := range canonical {
		if err := CheckConfigLayerLock(s, nil, api.LayerKind(layerKind), layerName, action, door, target); err != nil {
			return nil, 0, err
		}
	}
	netTbl, err := ensureLayerNetworkTable(doc, layerKind, layerName)
	if err != nil {
		return nil, 0, err
	}
	list := stringSliceFromAny(netTbl[key])
	ruleIDs = make([]string, len(canonical))
	for i, target := range canonical {
		if !slices.Contains(list, target) {
			list = append(list, target)
			added++
		}
		ruleIDs[i] = api.PolicyRuleID(layerKind, layerName, action, door, target, "")
	}
	if added == 0 {
		return ruleIDs, 0, nil
	}
	netTbl[key] = list
	if err := saveConfigMap(ctx, doc); err != nil {
		return nil, 0, err
	}
	return ruleIDs, added, nil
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

type policyRuleField struct {
	key    string
	action string
	door   string
	list   []string
}

func matchConfigPolicyRuleRemoval(netTbl map[string]any, layerKind, layerName, idOrTarget string) (fieldKey string, remaining []string, removed string, found bool) {
	fields := []policyRuleField{
		{key: "allow", action: "allow", door: api.DefaultPolicyDoor, list: stringSliceFromAny(netTbl["allow"])},
		{key: "deny", action: "deny", door: api.DefaultPolicyDoor, list: stringSliceFromAny(netTbl["deny"])},
		{key: "push", action: "allow", door: string(api.DoorPush), list: stringSliceFromAny(netTbl["push"])},
	}
	fi, rem, rm, ok := matchPolicyRuleFieldRemoval(fields, layerKind, layerName, idOrTarget)
	if !ok {
		return "", nil, "", false
	}
	return fields[fi].key, rem, rm, true
}

func matchPolicyRuleFieldRemoval(fields []policyRuleField, layerKind, layerName, idOrTarget string) (fieldIdx int, remaining []string, removed string, found bool) {
	want := strings.TrimSpace(idOrTarget)
	_, _, normPush, pushErr := api.NormalizePushRepo(want)
	for fi, f := range fields {
		if matchIdx := slices.Index(f.list, want); matchIdx >= 0 {
			rem, rm := removeIndexFromSlice(f.list, matchIdx)
			return fi, rem, rm, true
		}
	}
	if fi, matchIdx, ok := findUniquePolicyRuleFieldIDMatch(fields, layerKind, layerName, want); ok {
		rem, rm := removeIndexFromSlice(fields[fi].list, matchIdx)
		return fi, rem, rm, true
	}
	for fi, f := range fields {
		for i, entry := range f.list {
			if policyRuleEntryFuzzyMatches(f.door, entry, want, normPush, pushErr == nil) {
				rem, rm := removeIndexFromSlice(f.list, i)
				return fi, rem, rm, true
			}
		}
	}
	return -1, nil, "", false
}

func removeIndexFromSlice(list []string, idx int) ([]string, string) {
	out := make([]string, 0, len(list)-1)
	out = append(out, list[:idx]...)
	out = append(out, list[idx+1:]...)
	return out, list[idx]
}

func findUniquePolicyRuleFieldIDMatch(fields []policyRuleField, layerKind, layerName, want string) (int, int, bool) {
	var (
		matchField = -1
		matchIdx   = -1
		matches    int
	)
	for fi, f := range fields {
		for i, entry := range f.list {
			fullID := api.PolicyRuleFullID(layerKind, layerName, f.action, f.door, entry, "")
			if api.PolicyRuleIDMatches(fullID, want) {
				matches++
				if matches > 1 {
					return -1, -1, false
				}
				matchField = fi
				matchIdx = i
			}
		}
	}
	return matchField, matchIdx, matches == 1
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
	if buf.Len() > MaxConfigBytes {
		return &UserError{
			Msg:  fmt.Sprintf("cannot save config.toml: encoded size (%s) exceeds the %s limit", formatCopySize(int64(buf.Len())), formatCopySize(MaxConfigBytes)),
			Hint: "Remove unused rules or profiles from config.toml and try again.",
			Code: "config_too_big",
			Kind: KindRefused,
		}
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
