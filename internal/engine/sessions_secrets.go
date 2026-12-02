package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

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
			clsSettings := settings
			if e.store != nil {
				if _, statErr := os.Stat(e.store.SettingsPath()); statErr == nil {
					raw, rerr := e.store.LoadSettingsRawStrict()
					if rerr != nil {
						return nil, nil, rerr
					}
					clsSettings = raw
				}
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
	allowed := make(map[string]bool, len(secretNames)+len(sshKeyNames))
	for _, n := range secretNames {
		allowed[n] = true
	}
	for _, n := range sshKeyNames {
		allowed[n] = true
	}
	values := make(map[string]api.Secret, len(req.PreFetchedSecrets))
	for k, v := range req.PreFetchedSecrets {
		if excludedSecrets[k] || excludedSSHKeys[k] {
			continue
		}
		if req.FetchSecrets == nil && !allowed[k] {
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
			if excludedSecrets[k] || excludedSSHKeys[k] {
				continue
			}
			if req.FetchSecrets == nil && !allowed[k] {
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
		filtered := make(map[string]api.Secret, len(raw))
		for k, v := range raw {
			if !excludedSecrets[k] && !excludedSSHKeys[k] {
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

func (e *Engine) ensureSecretGrant(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	names []string,
	conn SessionConn,
	secretTTY bool,
	obs Observer,
) error {
	if len(names) == 0 {
		return nil
	}
	err := client.CheckSecretGrant(settings, *h, names)
	if err == nil {
		return nil
	}
	var ue *client.UntrustedSecretError
	if !errors.As(err, &ue) || !secretTTY {
		return err
	}
	ans, perr := SafeObserver(obs).Ask(ctx, Question{
		Prompt: MustPrompt(PromptIDTrustHost),
		Text: fmt.Sprintf(
			"%s is not marked trusted. It would hold %s in memory, and its root could read it. Mark %s trusted?",
			h.Name, strings.Join(ue.Secrets, ", "), h.Name,
		),
		Need:   fmt.Sprintf("a yes to mark %s trusted for %s", client.CleanLine(h.Name), strings.Join(ue.Secrets, ", ")),
		Target: h.Name,
		Detail: map[string]any{"host": h.Name, "secrets": ue.Secrets},
	})
	if perr != nil {
		return perr
	}
	if !ans.Confirmed {
		return err
	}
	if err := e.markHostTrustedAfterPrompt(ctx, h, conn, obs); err != nil {
		return err
	}
	return client.CheckSecretGrant(settings, *h, names)
}

func (e *Engine) markHostTrustedAfterPrompt(ctx context.Context, h *client.Host, conn SessionConn, obs Observer) error {
	orig := cloneHost(*h)
	unlock, err := e.store.LockHost(ctx, orig.Name, "host set")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := e.store.FindHost(orig.Name)
	if err != nil {
		return err
	}
	if !sameHostConnectionIdentity(orig, cur) {
		return &Error{
			Code:    "host_changed",
			Kind:    client.KindRefused,
			Message: fmt.Sprintf("saved host %s changed its connection target after connecting; refusing to mark this connection trusted", orig.Name),
			Try:     Try{Text: "Run the command again to connect to the updated host and confirm trust."},
		}
	}
	if !cur.Trusted {
		prev := cloneHost(cur)
		if err := e.verifyHostBeforeTrust(ctx, cur, true); err != nil {
			return err
		}
		cur.Trusted = true
		if err := e.store.SaveHostIfUnchanged(ctx, &prev, cur); err != nil {
			return err
		}
		emitSayStep(obs, "host.trust_changed", cur.Name+": trusted false → true.")
	}
	*h = cur
	if tm, ok := connCap[hostTrustMarker](conn); ok {
		tm.MarkHostTrusted()
	}
	return nil
}

func sameHostConnectionIdentity(a, b client.Host) bool {
	if a.Name != b.Name || a.SSH != b.SSH || a.SSHConfig != b.SSHConfig {
		return false
	}
	if (a.Provider == nil) != (b.Provider == nil) {
		return false
	}
	if a.Provider != nil && a.Provider.Script != b.Provider.Script {
		return false
	}
	if (a.Machine == nil) != (b.Machine == nil) {
		return false
	}
	if a.Machine != nil {
		am, bm := a.Machine, b.Machine
		if am.Provider != bm.Provider || am.ID != bm.ID || am.User != bm.User ||
			am.Image != bm.Image || am.Template != bm.Template || am.Created != bm.Created ||
			am.Session != bm.Session || am.SessionID != bm.SessionID {
			return false
		}
	}
	return true
}

func (e *Engine) verifyHostBeforeTrust(ctx context.Context, h client.Host, interactive bool) error {
	dctx, cancel := context.WithTimeout(client.WithoutInstall(ctx), 30*time.Second)
	defer cancel()
	conn, err := e.dialSession(dctx, h, interactive)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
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
