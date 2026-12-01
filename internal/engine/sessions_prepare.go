package engine

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// prepareSimpleStart handles adapters that pass a pre-built NewArgs (such as
// the Bubble Tea launcher's new-session form and quick-start line) while still
// enforcing policy layers, locks, laptop lockdown, gateway secrets, SSH keys
// and secret bindings through the shared core pipeline (decision 0066).
func (e *Engine) prepareSimpleStart(ctx context.Context, prep *PreparedSessionStart, settings, rawSettings client.Settings, obs Observer) error {
	req := prep.Req
	var a client.NewArgs
	if req.BaseArgs != nil {
		a = *req.BaseArgs
	}
	if a.Agent == "" {
		a.Agent = req.Agent
	}
	a = ApplyTerminalArgs(a, req.Terminal, settings)
	effReq := mergeBaseArgsIntoRequest(req, a)

	earlyWall, err := e.earlyWallFromLayers(prep.Host, rawSettings, effReq, prep.Resources)
	if err != nil {
		return err
	}

	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, owned, err := e.ensureStartConn(cctx, prep.Host, req)
	if err != nil {
		return err
	}
	prep.Conn, prep.OwnedConn = conn, owned

	wallPlan := client.WallPlan{
		Level:          a.Wall,
		Downgraded:     a.Downgrade,
		Floor:          a.WallFloor,
		DowngradedFrom: a.DowngradedFrom,
	}
	if !req.WallResolved {
		wantWall := firstNonEmpty(effReq.Wall, earlyWall)
		plan, dp, werr := resolveWallWithMemoProbe(cctx, conn, prep.Host, settings, wantWall, effReq.Downgrade, req.ReturnQuestions, req.ProbeWall)
		if dp != nil {
			prep.Args = a
			prep.DowngradePrompt = dp
			return nil
		}
		if werr != nil {
			return werr
		}
		wallPlan = plan
		applyWallPlanToArgs(&a, plan)
		emitWallNoticeSteps(obs, plan)
	}
	prep.WallPlan = wallPlan

	cc := clientConnOf(conn)
	effectiveFloor := firstNonEmpty(wallPlan.Floor, a.WallFloor, prep.Host.WallFloor)
	layerPrep, err := e.resolveSessionLayers(cctx, cc, prep.Host, rawSettings, effReq, prep.Resources, effectiveFloor, obs)
	if err != nil {
		return err
	}
	if err := e.applySimpleStartLayersAndSecrets(cctx, conn, cc, prep, settings, effReq, &wallPlan, layerPrep, &a, obs); err != nil {
		return err
	}
	applyMergedPolicyToNewArgs(&a, layerPrep)
	if prep.Host.IsSessionMachine() {
		applySessionMachineSecrets(&a)
	}
	prep.Args = a
	prep.WallPlan = wallPlan
	prep.Layers = layerPrep
	return nil
}

func (e *Engine) applySimpleStartLayersAndSecrets(
	ctx context.Context,
	conn SessionConn,
	cc *client.Conn,
	prep *PreparedSessionStart,
	settings client.Settings,
	effReq StartSessionRequest,
	wallPlan *client.WallPlan,
	layerPrep *preparedLayers,
	a *client.NewArgs,
	obs Observer,
) error {
	if layerPrep != nil && layerPrep.policy != nil {
		sb := layerPrep.policy.Sandbox
		if sb.Wall != "" && sb.Wall != client.WallAuto && sb.Wall != wallPlan.Level && wallPlan.Level != "plain" {
			nextPlan, err := client.ResolveWallByName(prep.Host, settings, sb.Wall, effReq.Downgrade, func() (string, error) {
				return probeSessionWallFloor(ctx, conn, prep.Req.ProbeWall)
			})
			if err != nil {
				return err
			}
			*wallPlan = nextPlan
			applyWallPlanToArgs(a, nextPlan)
			emitWallNoticeSteps(obs, nextPlan)
		}
		if err := e.applyMergedSandboxToResources(prep.Resources, sb, effReq); err != nil {
			return err
		}
	}
	if a.Secrets != nil {
		return nil
	}
	if prep.Req.PreFetchedSecrets != nil {
		a.Secrets = prep.Req.PreFetchedSecrets
		if len(a.SecretBinds) == 0 && len(prep.Req.SecretBinds) > 0 {
			a.SecretBinds = prep.Req.SecretBinds
		}
		return nil
	}
	secretReq := effReq
	repoOrigin := ""
	if layerPrep != nil {
		repoOrigin = layerPrep.repoOrigin
		if layerPrep.policy != nil {
			secretReq.Secrets = mergeStringListUnique(layerPrep.policy.Sandbox.Secrets, effReq.Secrets)
			secretReq.SSHKeys = mergeStringListUnique(layerPrep.policy.Sandbox.SSHKeys, effReq.SSHKeys)
			if wallPlan.Level != "" && wallPlan.Level != api.LevelNone && layerPrep.policy.Network.Unknown == "classify" &&
				layerPrep.policy.Classifier.Judge == api.ClassifierJudgeModel && layerPrep.policy.Classifier.Key != "" &&
				!slices.Contains(secretReq.Secrets, layerPrep.policy.Classifier.Key) {
				secretReq.Secrets = append(append([]string(nil), secretReq.Secrets...), layerPrep.policy.Classifier.Key)
			}
		}
	}
	sshKeyNames, values, binds, err := e.resolveSessionSecrets(ctx, settings, &prep.Host, cc, secretReq, wallPlan.Level, repoOrigin, obs)
	if err != nil {
		return err
	}
	a.Secrets = values
	if len(sshKeyNames) > 0 {
		a.SSHKeys = sshKeyNames
	}
	if len(binds) > 0 {
		a.SecretBinds = binds
	}
	return nil
}

func applyWallPlanToArgs(a *client.NewArgs, plan client.WallPlan) {
	a.Wall = plan.Level
	a.Downgrade = plan.Downgraded
	a.WallFloor = plan.Floor
	a.DowngradedFrom = plan.DowngradedFrom
}

func mergeBaseArgsIntoRequest(req StartSessionRequest, a client.NewArgs) StartSessionRequest {
	if req.Agent == "" {
		req.Agent = a.Agent
	}
	if req.Dir == "" {
		req.Dir = a.Cwd
	}
	if req.Wall == "" {
		req.Wall = a.Wall
	}
	req.Downgrade = req.Downgrade || a.Downgrade
	if req.Preset == "" {
		req.Preset = a.Preset
	}
	if req.Profile == "" {
		req.Profile = a.Profile
	}
	if len(req.Allow) == 0 {
		req.Allow = a.NetworkAllow
	}
	if len(req.Deny) == 0 {
		req.Deny = a.NetworkDeny
	}
	if len(req.Expose) == 0 {
		req.Expose = a.ExposedSecrets
	}
	if len(req.SSHKeys) == 0 {
		req.SSHKeys = a.SSHKeys
	}
	if req.Image == "" {
		req.Image = a.Image
	}
	req.KeepSystem = req.KeepSystem || a.KeepSystem
	req.Docker = req.Docker || a.Docker
	if req.In == "" {
		req.In = a.In
	}
	return req
}

type resolvedStartAuth struct {
	wallPlan    client.WallPlan
	sshKeyNames []string
	values      map[string]api.Secret
	secretBinds map[string]api.SecretBind
}

func (e *Engine) prepareFullStart(ctx context.Context, prep *PreparedSessionStart, settings, rawSettings client.Settings, obs Observer) error {
	req := prep.Req
	askedWall, err := e.resolveAskedWall(prep, rawSettings)
	if err != nil {
		return err
	}
	earlyRepoOrigin := seedRepoOrigin(prep.Resources)
	deferWallForRuntime := req.AutoCandidate != nil && req.AutoCandidate.NeedsRuntime
	auth, wallResolved, dp, err := e.resolvePreDialStart(ctx, prep, settings, askedWall, earlyRepoOrigin, deferWallForRuntime, obs)
	if dp != nil {
		if req.BaseArgs != nil {
			prep.Args = *req.BaseArgs
		}
		prep.DowngradePrompt = dp
		return nil
	}
	if err != nil {
		return err
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 60*time.Second)
	conn, owned, err := e.ensureStartConn(dialCtx, prep.Host, req)
	dialCancel()
	if err != nil {
		return err
	}
	prep.Conn, prep.OwnedConn = conn, owned

	cc := clientConnOf(conn)
	if cc != nil && req.AutoCandidate == nil {
		drainCtx, drainCancel := context.WithTimeout(e.clientCtx(ctx), 60*time.Second)
		client.DrainPendingPolicyForHost(drainCtx, prep.Host, cc, nil)
		drainCancel()
	}
	if deferWallForRuntime && cc != nil && cc.HasFeature("runtime") {
		if err := e.ensureCandidateRuntime(ctx, cc, prep.Host, *req.AutoCandidate, req, obs); err != nil {
			return err
		}
	}
	prepCtx, prepCancel := context.WithTimeout(ctx, 60*time.Second)
	defer prepCancel()
	if !wallResolved {
		dp, rerr := e.resolvePostDialStart(prepCtx, prep, conn, cc, settings, askedWall, earlyRepoOrigin, &auth, obs)
		if dp != nil {
			if req.BaseArgs != nil {
				prep.Args = *req.BaseArgs
			}
			prep.DowngradePrompt = dp
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
	emitWallNoticeSteps(obs, auth.wallPlan)
	return e.finalizeFullStart(ctx, prepCtx, prep, cc, settings, rawSettings, &auth, obs)
}

func (e *Engine) resolveAskedWall(prep *PreparedSessionStart, rawSettings client.Settings) (string, error) {
	req := prep.Req
	if req.AutoCandidate != nil && req.AutoBaseNeed != nil {
		return client.ResolveAutoStartWall(*req.AutoCandidate, *req.AutoBaseNeed), nil
	}
	earlyWall, err := e.earlyWallFromLayers(prep.Host, rawSettings, req, prep.Resources)
	if err != nil {
		return "", err
	}
	if req.Wall == "" && earlyWall != "" {
		return earlyWall, nil
	}
	return req.Wall, nil
}

func (e *Engine) resolvePreDialStart(
	ctx context.Context,
	prep *PreparedSessionStart,
	settings client.Settings,
	askedWall, earlyRepoOrigin string,
	deferWallForRuntime bool,
	obs Observer,
) (resolvedStartAuth, bool, *DowngradePrompt, error) {
	req := prep.Req
	var auth resolvedStartAuth
	wallResolved := req.In != "" || req.WallResolved
	if req.WallResolved && req.BaseArgs != nil {
		auth.wallPlan = client.WallPlan{
			Level:          req.BaseArgs.Wall,
			Downgraded:     req.BaseArgs.Downgrade,
			Floor:          req.BaseArgs.WallFloor,
			DowngradedFrom: req.BaseArgs.DowngradedFrom,
		}
	}
	if !wallResolved && !deferWallForRuntime && (askedWall == "plain" || strings.TrimSpace(prep.Host.WallFloor) != "") {
		plan, dp, err := resolveWallWithMemoProbe(ctx, nil, prep.Host, settings, askedWall, req.Downgrade, req.ReturnQuestions, nil)
		if dp != nil {
			return auth, false, dp, nil
		}
		if err != nil {
			return auth, false, nil, err
		}
		auth.wallPlan = plan
		wallResolved = true
	}
	if wallResolved {
		sk, vals, binds, err := e.resolveSessionSecrets(ctx, settings, &prep.Host, nil, req, auth.wallPlan.Level, earlyRepoOrigin, obs)
		if err != nil {
			return auth, false, nil, err
		}
		auth.sshKeyNames, auth.values, auth.secretBinds = sk, vals, binds
	}
	return auth, wallResolved, nil, nil
}

func (e *Engine) resolvePostDialStart(
	dctx context.Context,
	prep *PreparedSessionStart,
	conn SessionConn,
	cc *client.Conn,
	settings client.Settings,
	askedWall, earlyRepoOrigin string,
	auth *resolvedStartAuth,
	obs Observer,
) (*DowngradePrompt, error) {
	req := prep.Req
	plan, dp, err := resolveWallWithMemoProbe(dctx, conn, prep.Host, settings, askedWall, req.Downgrade, req.ReturnQuestions, req.ProbeWall)
	if dp != nil || err != nil {
		return dp, err
	}
	auth.wallPlan = plan
	sk, vals, binds, err := e.resolveSessionSecrets(dctx, settings, &prep.Host, cc, req, plan.Level, earlyRepoOrigin, obs)
	if err != nil {
		return nil, err
	}
	auth.sshKeyNames, auth.values, auth.secretBinds = sk, vals, binds
	return nil, nil
}

func (e *Engine) finalizeFullStart(
	ctx, dctx context.Context,
	prep *PreparedSessionStart,
	cc *client.Conn,
	settings, rawSettings client.Settings,
	auth *resolvedStartAuth,
	obs Observer,
) error {
	req := prep.Req
	layerPrep, err := e.resolveSessionLayers(dctx, cc, prep.Host, rawSettings, req, prep.Resources, auth.wallPlan.Floor, obs)
	if err != nil {
		return err
	}
	if err := e.reconcileSessionLayers(dctx, cc, &prep.Host, settings, req, &auth.wallPlan, prep.Resources, layerPrep, &auth.sshKeyNames, &auth.values, &auth.secretBinds, obs); err != nil {
		return err
	}
	a := buildNewArgsForStart(req, settings, auth.wallPlan, auth.sshKeyNames, auth.values, auth.secretBinds)
	applyMergedPolicyToNewArgs(&a, layerPrep)
	if !req.SkipImagePrepare {
		if err := prepareSessionImage(e.clientCtx(ctx), cc, settings, auth.wallPlan.Level, req.In, &a, obs); err != nil {
			return err
		}
	}
	if prep.Host.IsSessionMachine() {
		applySessionMachineSecrets(&a)
	}
	if len(req.Argv) > 0 {
		a.Argv = req.Argv
	}
	if req.In != "" {
		if err := applyInSession(dctx, prep.Conn, prep.Host.Name, req, &a); err != nil {
			return err
		}
	}
	if req.Setup != "" {
		a.Setup = req.Setup
	}
	prep.Args, prep.WallPlan, prep.Layers = a, auth.wallPlan, layerPrep
	return nil
}

func (e *Engine) ensureStartConn(ctx context.Context, h client.Host, req StartSessionRequest) (SessionConn, bool, error) {
	if req.Conn != nil {
		return req.Conn, false, nil
	}
	conn, err := e.dialSession(ctx, h, req.DialInteractive)
	if err != nil {
		return nil, false, err
	}
	return conn, true, nil
}
