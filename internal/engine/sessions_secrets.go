package engine

import (
	"context"
	"errors"
	"fmt"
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
	conn *client.Conn,
	req StartSessionRequest,
	wallLevel, repoOrigin string,
	obs Observer,
) ([]string, map[string]api.Secret, map[string]api.SecretBind, error) {
	secretNames := client.GatewaySecretNames(settings, *h, req.Agent, wallLevel, req.Secrets, req.Expose)
	secretNames = filterExcludedNames(secretNames, excludedSetItems(req.Sets, "sandbox.secrets"))
	excludedSSHKeys := excludedSetItems(req.Sets, "sandbox.ssh_keys")
	cliSSHKeys := filterExcludedNames(req.SSHKeys, excludedSSHKeys)
	if wallLevel != "" && wallLevel != api.LevelNone {
		clsSettings := settings
		if e.store != nil {
			if _, statErr := os.Stat(e.store.SettingsPath()); statErr == nil {
				raw, rerr := e.store.LoadSettingsRawStrict()
				if rerr != nil {
					return nil, nil, nil, rerr
				}
				clsSettings = raw
			}
		}
		effUnknown, effCls, cerr := client.ResolveEffectiveClassifierForHost(clsSettings, h, req.Profile, repoOrigin, req.Sets)
		if cerr != nil {
			return nil, nil, nil, cerr
		}
		if effUnknown == "classify" &&
			effCls.Judge == api.ClassifierJudgeModel && effCls.Key != "" && !slices.Contains(secretNames, effCls.Key) {
			secretNames = append(secretNames, effCls.Key)
		}
	}
	if req.PreFetchedSecrets != nil {
		binds := req.SecretBinds
		if binds == nil {
			binds = client.SecretBindsFor(settings, secretNames)
		}
		return slices.Clone(req.SSHKeys), req.PreFetchedSecrets, binds, nil
	}
	if err := client.CheckPlainSecretsNotSSHKeys(settings, secretNames); err != nil {
		return nil, nil, nil, err
	}
	if req.FetchSecrets == nil {
		if err := client.CheckSecretsDefined(settings, secretNames); err != nil {
			return nil, nil, nil, err
		}
	}
	sshKeyNames, values, err := e.fetchSecretsAndSSHKeys(ctx, settings, h, conn, wallLevel, req.In, secretNames, cliSSHKeys, excludedSSHKeys, req.Terminal.SecretTTY, req.FetchSecrets, obs)
	if err != nil {
		return nil, nil, nil, err
	}
	return sshKeyNames, values, client.SecretBindsFor(settings, secretNames), nil
}

func (e *Engine) fetchSecretsAndSSHKeys(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	conn *client.Conn,
	wallLevel, inSession string,
	secretNames, cliSSHKeys []string,
	excludedSSHKeys map[string]bool,
	secretTTY bool,
	fetchOverride func(context.Context, client.Host) (map[string]api.Secret, error),
	obs Observer,
) ([]string, map[string]api.Secret, error) {
	var sshKeyNames []string
	if inSession == "" {
		walled := wallLevel != "" && wallLevel != api.LevelNone
		if !walled && len(cliSSHKeys) > 0 {
			return nil, nil, &client.UserError{
				Msg:  "--ssh-key requires a walled session",
				Hint: "Pass --wall process (or gvisor) to start a sandboxed session.",
				Code: "ssh_key_wall",
				Kind: client.KindUsage,
			}
		}
		if walled {
			var hostKeys []string
			if h.Sandbox != nil {
				hostKeys = h.Sandbox.SSHKeys
			}
			var err error
			sshKeyNames, err = client.MergeSSHKeyLayers(settings.Sandbox.SSHKeys, hostKeys, cliSSHKeys)
			if err != nil {
				return nil, nil, err
			}
			sshKeyNames = filterExcludedNames(sshKeyNames, excludedSSHKeys)
			if fetchOverride == nil || len(sshKeyNames) > 0 {
				if err := client.ValidateSSHKeyNames(settings, sshKeyNames); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	fetchNames := append(append([]string(nil), secretNames...), sshKeyNames...)
	if err := e.ensureSecretGrant(ctx, settings, h, fetchNames, conn, secretTTY, obs); err != nil {
		return nil, nil, err
	}
	if fetchOverride != nil {
		values, err := fetchOverride(ctx, *h)
		if err != nil {
			return nil, nil, err
		}
		return sshKeyNames, values, nil
	}
	values, err := client.FetchSecrets(ctx, settings, fetchNames, secretTTY)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range sshKeyNames {
		if err := client.ValidateSSHKeyMaterial(k, values[k]); err != nil {
			clear(values)
			return nil, nil, err
		}
	}
	return sshKeyNames, values, nil
}

func (e *Engine) ensureSecretGrant(
	ctx context.Context,
	settings client.Settings,
	h *client.Host,
	names []string,
	conn *client.Conn,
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
		Prompt: PromptTrustHost,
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

func (e *Engine) markHostTrustedAfterPrompt(ctx context.Context, h *client.Host, conn *client.Conn, obs Observer) error {
	unlock, err := e.store.LockHost(ctx, h.Name, "host set")
	if err != nil {
		return err
	}
	defer unlock()

	cur, err := e.store.FindHost(h.Name)
	if err != nil {
		return err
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
	if conn != nil {
		conn.Host = cur
	}
	return nil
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
