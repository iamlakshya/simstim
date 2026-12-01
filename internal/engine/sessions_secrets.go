package engine

import (
	"context"
	"errors"
	"fmt"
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
		if effUnknown, effCls := client.ResolveEffectiveClassifier(settings, req.Profile, repoOrigin); effUnknown == "classify" &&
			effCls.Judge == api.ClassifierJudgeModel && effCls.Key != "" && !slices.Contains(secretNames, effCls.Key) {
			secretNames = append(secretNames, effCls.Key)
		}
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

// PromptTrustHost is the internal yes/no confirmation used when sending a
// secret to an untrusted host on an interactive secret terminal.
var PromptTrustHost = Prompt{
	ID:         "session.trust_host",
	AnswerKind: AnswerBool,
	Default:    false,
	Keep:       true,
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

// PromptUpgradeRuntime is the internal yes/no confirmation used on shared
// hosts before installing missing runtime files on use.
var PromptUpgradeRuntime = Prompt{
	ID:         "session.upgrade_runtime",
	AnswerKind: AnswerBool,
	Default:    false,
	Keep:       true,
}

func (e *Engine) upgradeRuntimeOnStart(
	ctx context.Context,
	conn *client.Conn,
	h client.Host,
	a client.NewArgs,
	interactive bool,
	manifestOverride func() api.RuntimeManifest,
	obs Observer,
) error {
	if a.In != "" || conn == nil || !conn.HasFeature("runtime") {
		return nil
	}
	wallLevel := strings.ToLower(strings.TrimSpace(a.Wall))
	if wallLevel != api.LevelMicroVM && wallLevel != api.LevelGVisor {
		return nil
	}
	manifest := e.getRuntimeManifest(manifestOverride)
	if len(manifest.Items) == 0 {
		return nil
	}
	var confirm func([]api.RuntimeAsset) (bool, error)
	if interactive {
		confirm = func(missing []api.RuntimeAsset) (bool, error) {
			suffix := "s"
			if len(missing) == 1 {
				suffix = ""
			}
			ans, err := SafeObserver(obs).Ask(ctx, Question{
				Prompt: PromptUpgradeRuntime,
				Text:   fmt.Sprintf("Install %d updated runtime file%s on shared host %s?", len(missing), suffix, h.Name),
				Target: h.Name,
				Detail: map[string]any{"host": h.Name, "missing_count": len(missing)},
			})
			if err != nil {
				return false, err
			}
			return ans.Confirmed, nil
		}
	}
	out := newStepLineWriter(obs, "session.runtime", true)
	uctx, cancel := context.WithTimeout(e.clientCtx(ctx), 5*time.Minute)
	defer cancel()
	_, err := client.UpgradeRuntimeOnUse(uctx, conn, client.UpgradeRuntimeOptions{
		Host:      h,
		WallLevel: wallLevel,
		Manifest:  manifest,
		Out:       out,
		Quiet:     false,
		Confirm:   confirm,
		EnsureOptions: client.EnsureRuntimeOptions{
			Interactive: interactive,
		},
	})
	return err
}

func (e *Engine) ensureCandidateRuntime(
	ctx context.Context,
	conn *client.Conn,
	h client.Host,
	c client.Candidate,
	req StartSessionRequest,
	obs Observer,
) error {
	arch := ""
	if c.Facts != nil {
		arch = c.Facts.Arch
	}
	manifest := e.getRuntimeManifest(req.RuntimeManifest)
	if arch == "" || len(manifest.ItemsForArch(arch)) == 0 {
		return nil
	}
	rctx, rcancel := context.WithTimeout(e.clientCtx(ctx), 10*time.Minute)
	defer rcancel()
	t, err := client.HostTransport(rctx, h, false)
	if err != nil {
		return err
	}
	_, err = client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
		Manifest:    manifest,
		Arch:        arch,
		Transport:   t,
		Interactive: req.Interactive,
		Out:         newStepLineWriter(obs, "session.runtime", false),
	})
	return err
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
