package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func (e *Engine) resolveSessionSecrets(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	conn SessionConn,
	req StartSessionRequest,
	wallLevel string,
	lp *preparedLayers,
	repoOrigin string,
	obs Observer,
) ([]string, map[string]api.Secret, map[string]api.SecretBind, error) {
	if lp != nil && repoOrigin == "" {
		repoOrigin = lp.repoOrigin
	}
	secretNames, excludedSecrets, err := e.resolveSessionSecretNames(settings, h, req, wallLevel, lp, repoOrigin)
	if err != nil {
		return nil, nil, nil, err
	}
	sshKeyNames, excludedSSHKeys, err := resolveSessionSSHKeyNames(settings, *h, req, wallLevel, lp)
	if err != nil {
		return nil, nil, nil, err
	}
	if req.PreFetchedSecrets != nil {
		return e.resolvePreFetchedCredentials(
			ctx, settings, h, conn, req,
			secretNames, sshKeyNames, excludedSecrets, excludedSSHKeys, obs,
		)
	}
	values, err := e.fetchCredentialValues(
		ctx, settings, h, conn,
		secretNames, sshKeyNames, excludedSecrets, excludedSSHKeys,
		req.Terminal.SecretTTY, req.FetchSecrets, obs,
	)
	if err != nil {
		return nil, nil, nil, err
	}
	return sshKeyNames, values, client.SecretBindsFor(settings, secretNames), nil
}

func (e *Engine) resolveSessionSecretNames(
	settings client.Settings,
	h *client.Host,
	req StartSessionRequest,
	wallLevel string,
	lp *preparedLayers,
	repoOrigin string,
) ([]string, map[string]bool, error) {
	setExcluded := excludedSetItems(req.Sets, "sandbox.secrets")
	var layerExcluded map[string]bool
	if lp != nil {
		layerExcluded = excludedPolicyListItems(lp.layers, func(sb *api.LayerSandbox) []string {
			return sb.Secrets
		})
	}
	for _, list := range [][]string{req.Secrets, req.Expose} {
		for _, raw := range list {
			if name := strings.TrimSpace(raw); name != "" {
				delete(layerExcluded, name)
			}
		}
	}
	excluded := mergeExcludedMap(layerExcluded, setExcluded)
	asked := req.Secrets
	if lp != nil && lp.policy != nil {
		asked = mergeStringListUnique(lp.policy.Sandbox.Secrets, req.Secrets)
	}
	names := client.GatewaySecretNames(settings, *h, req.Agent, wallLevel, asked, req.Expose)
	names = filterExcludedNames(names, excluded)
	if wallLevel != "" && wallLevel != api.LevelNone {
		var effUnknown, effJudge, effKey string
		if lp != nil && lp.policy != nil {
			effUnknown = lp.policy.Network.Unknown
			effJudge = lp.policy.Classifier.Judge
			effKey = lp.policy.Classifier.Key
		} else {
			clsSettings, rerr := e.resolveClassifierSettings(settings, req)
			if rerr != nil {
				return nil, nil, rerr
			}
			u, cls, cerr := client.ResolveEffectiveClassifierForHost(clsSettings, h, req.Profile, repoOrigin, req.Sets)
			if cerr != nil {
				return nil, nil, cerr
			}
			effUnknown, effJudge, effKey = u, cls.Judge, cls.Key
		}
		if effUnknown == "classify" && effJudge == api.ClassifierJudgeModel &&
			effKey != "" && !excluded[effKey] && !slices.Contains(names, effKey) {
			names = append(names, effKey)
		}
	}
	return names, excluded, nil
}

func (e *Engine) resolveClassifierSettings(settings client.Settings, req StartSessionRequest) (client.Settings, error) {
	if req.RawSettings != nil {
		return *req.RawSettings, nil
	}
	if e.store == nil {
		return settings, nil
	}
	path := e.store.SettingsPath()
	_, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return settings, nil
	}
	raw, rerr := e.store.LoadSettingsRawStrict()
	if rerr != nil {
		return client.Settings{}, rerr
	}
	if statErr != nil {
		return client.Settings{}, fmt.Errorf("inspect %s: %w", path, statErr)
	}
	return raw, nil
}

func resolveSessionSSHKeyNames(
	settings client.Settings,
	h client.Host,
	req StartSessionRequest,
	wallLevel string,
	lp *preparedLayers,
) ([]string, map[string]bool, error) {
	setExcluded := excludedSetItems(req.Sets, "sandbox.ssh_keys")
	var layerExcluded map[string]bool
	if lp != nil {
		layerExcluded = excludedPolicyListItems(lp.layers, func(sb *api.LayerSandbox) []string {
			return sb.SSHKeys
		})
	}
	cliSSHKeys := filterExcludedNames(req.SSHKeys, setExcluded)
	layerExcluded = applyListExclusions(layerExcluded, cliSSHKeys)
	excluded := mergeExcludedMap(layerExcluded, setExcluded)
	if req.In != "" {
		return nil, excluded, nil
	}
	walled := wallLevel != "" && wallLevel != api.LevelNone
	if !walled {
		if len(cliSSHKeys) > 0 {
			return nil, nil, &client.UserError{
				Msg:  "--ssh-key requires a walled session",
				Hint: "Pass --wall process (or gvisor) to start a sandboxed session.",
				Code: "ssh_key_wall",
				Kind: client.KindUsage,
			}
		}
		return nil, excluded, nil
	}
	var sshKeyNames []string
	var err error
	if lp != nil && lp.policy != nil {
		// Policy resolution already merged global, host, profile, repo and
		// session layers (including any "!KEY" exclusions). Do not re-merge
		// global or host settings, which would restore excluded keys.
		sshKeyNames, err = client.MergeSSHKeyLayers(lp.policy.Sandbox.SSHKeys, cliSSHKeys)
	} else {
		var hostKeys []string
		if h.Sandbox != nil {
			hostKeys = h.Sandbox.SSHKeys
		}
		sshKeyNames, err = client.MergeSSHKeyLayers(settings.Sandbox.SSHKeys, hostKeys, cliSSHKeys)
	}
	if err != nil {
		return nil, nil, err
	}
	sshKeyNames = filterExcludedNames(sshKeyNames, setExcluded)
	return sshKeyNames, excluded, nil
}

func (e *Engine) resolvePreFetchedCredentials(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	conn SessionConn,
	req StartSessionRequest,
	secretNames, sshKeyNames []string,
	excludedSecrets, excludedSSHKeys map[string]bool,
	obs Observer,
) ([]string, map[string]api.Secret, map[string]api.SecretBind, error) {
	allowed := allowedCredentialSet(secretNames, sshKeyNames)
	allowUnlisted := req.FetchSecrets != nil
	values := make(map[string]api.Secret, len(req.PreFetchedSecrets))
	for k, v := range req.PreFetchedSecrets {
		if !credentialValueAllowed(k, allowed, excludedSecrets, excludedSSHKeys, allowUnlisted) {
			continue
		}
		values[k] = v
	}
	var missingSecrets, missingSSHKeys []string
	for _, n := range secretNames {
		if _, ok := values[n]; !ok {
			missingSecrets = append(missingSecrets, n)
		}
	}
	for _, n := range sshKeyNames {
		if _, ok := values[n]; !ok {
			missingSSHKeys = append(missingSSHKeys, n)
		}
	}
	if len(missingSecrets) > 0 || len(missingSSHKeys) > 0 {
		fetched, err := e.fetchCredentialValues(
			ctx, settings, h, conn,
			missingSecrets, missingSSHKeys, excludedSecrets, excludedSSHKeys,
			req.Terminal.SecretTTY, req.FetchSecrets, obs,
		)
		if err != nil {
			return nil, nil, nil, err
		}
		for k, v := range fetched {
			if !credentialValueAllowed(k, allowed, excludedSecrets, excludedSSHKeys, allowUnlisted) {
				continue
			}
			values[k] = v
		}
	}
	binds := filterSecretBinds(settings, req.SecretBinds, secretNames, missingSecrets)
	return sshKeyNames, values, binds, nil
}

func filterSecretBinds(
	settings client.Settings,
	existing map[string]api.SecretBind,
	secretNames, missingSecrets []string,
) map[string]api.SecretBind {
	if existing == nil {
		return client.SecretBindsFor(settings, secretNames)
	}
	allowed := make(map[string]bool, len(secretNames))
	for _, n := range secretNames {
		allowed[n] = true
	}
	out := make(map[string]api.SecretBind, len(secretNames))
	for k, v := range existing {
		if allowed[k] {
			out[k] = v
		}
	}
	if len(missingSecrets) > 0 {
		maps.Copy(out, client.SecretBindsFor(settings, missingSecrets))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (e *Engine) fetchCredentialValues(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	conn SessionConn,
	secretNames, sshKeyNames []string,
	excludedSecrets, excludedSSHKeys map[string]bool,
	secretTTY bool,
	fetchOverride func(context.Context, client.Host) (map[string]api.Secret, error),
	obs Observer,
) (map[string]api.Secret, error) {
	if err := client.CheckPlainSecretsNotSSHKeys(settings, secretNames); err != nil {
		return nil, err
	}
	if fetchOverride == nil {
		if err := client.CheckSecretsDefined(settings, secretNames); err != nil {
			return nil, err
		}
	}
	if fetchOverride == nil || len(sshKeyNames) > 0 {
		if err := client.ValidateSSHKeyNames(settings, sshKeyNames); err != nil {
			return nil, err
		}
	}
	fetchNames := append(append([]string(nil), secretNames...), sshKeyNames...)
	if err := e.ensureSecretGrant(ctx, settings, h, fetchNames, conn, secretTTY, obs); err != nil {
		return nil, err
	}
	if fetchOverride != nil {
		raw, err := fetchOverride(ctx, *h)
		if err != nil {
			return nil, err
		}
		if len(excludedSecrets) == 0 && len(excludedSSHKeys) == 0 {
			return raw, nil
		}
		allowed := allowedCredentialSet(secretNames, sshKeyNames)
		filtered := make(map[string]api.Secret, len(raw))
		for k, v := range raw {
			if credentialValueAllowed(k, allowed, excludedSecrets, excludedSSHKeys, true) {
				filtered[k] = v
			}
		}
		return filtered, nil
	}
	values, err := client.FetchSecrets(ctx, settings, fetchNames, secretTTY)
	if err != nil {
		return nil, err
	}
	for _, k := range sshKeyNames {
		if err := client.ValidateSSHKeyMaterial(k, values[k]); err != nil {
			clear(values)
			return nil, err
		}
	}
	return values, nil
}

func allowedCredentialSet(secretNames, sshKeyNames []string) map[string]bool {
	allowed := make(map[string]bool, len(secretNames)+len(sshKeyNames))
	for _, n := range secretNames {
		allowed[n] = true
	}
	for _, n := range sshKeyNames {
		allowed[n] = true
	}
	return allowed
}

func credentialValueAllowed(
	name string,
	allowed, excludedSecrets, excludedSSHKeys map[string]bool,
	allowUnlisted bool,
) bool {
	if allowed[name] {
		return true
	}
	if !allowUnlisted {
		return false
	}
	return !excludedSecrets[name] && !excludedSSHKeys[name]
}

func excludedPolicyListItems(layers []api.Layer, pick func(*api.LayerSandbox) []string) map[string]bool {
	var excluded map[string]bool
	for _, l := range layers {
		if l.Sandbox != nil {
			excluded = applyListExclusions(excluded, pick(l.Sandbox))
		}
	}
	return excluded
}

func applyListExclusions(excluded map[string]bool, items []string) map[string]bool {
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(item, "!"); ok {
			if name := strings.TrimSpace(rest); name != "" {
				if excluded == nil {
					excluded = map[string]bool{}
				}
				excluded[name] = true
			}
			continue
		}
		delete(excluded, item)
	}
	return excluded
}

func mergeExcludedMap(dst, src map[string]bool) map[string]bool {
	for k, v := range src {
		if !v {
			continue
		}
		if dst == nil {
			dst = make(map[string]bool, len(src))
		}
		dst[k] = true
	}
	return dst
}

// applySessionMachineSecrets records every non-SSH secret passed to a
// per-session machine as an exposed secret (isolation spec 21.8 step 6, Q22).
func applySessionMachineSecrets(a *client.NewArgs) {
	if len(a.Secrets) == 0 {
		return
	}
	sshSet := make(map[string]bool, len(a.SSHKeys))
	for _, k := range a.SSHKeys {
		sshSet[k] = true
	}
	exposed := make([]string, 0, len(a.Secrets))
	seen := make(map[string]bool, len(a.Secrets))
	for _, name := range a.ExposedSecrets {
		if trimmed := strings.TrimSpace(name); trimmed != "" && !sshSet[trimmed] && !seen[trimmed] {
			seen[trimmed] = true
			exposed = append(exposed, trimmed)
		}
	}
	for name := range a.Secrets {
		if !sshSet[name] && !seen[name] {
			seen[name] = true
			exposed = append(exposed, name)
		}
	}
	slices.Sort(exposed)
	a.ExposedSecrets = exposed
	a.SecretBinds = nil
}
