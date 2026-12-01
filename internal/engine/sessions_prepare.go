package engine

import (
	"context"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// prepareSimpleStart handles adapters that pass a pre-built NewArgs (such as
// the Bubble Tea launcher's new-session form and quick-start line) while still
// enforcing shared policy layers, locks and laptop lockdown.
func (e *Engine) prepareSimpleStart(ctx context.Context, prep *PreparedSessionStart, settings, rawSettings client.Settings, obs Observer) error {
	req := prep.Req
	var a client.NewArgs
	if req.BaseArgs != nil {
		a = *req.BaseArgs
	}
	explicitWall := firstNonEmpty(req.Wall, a.Wall)
	a = ApplyTerminalArgs(a, req.Terminal, settings)

	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, owned, err := e.ensureStartConn(cctx, prep.Host, req)
	if err != nil {
		return err
	}
	prep.Conn, prep.OwnedConn = conn, owned

	if !req.WallResolved {
		downgrade := req.Downgrade || a.Downgrade
		plan, dp, werr := resolveWallWithMemoProbe(cctx, conn, prep.Host, settings, explicitWall, downgrade, req.ReturnQuestions, req.ProbeWall)
		if dp != nil {
			prep.Args = a
			prep.DowngradePrompt = dp
			return nil
		}
		if werr != nil {
			return werr
		}
		prep.WallPlan = plan
		a.Wall = plan.Level
		a.Downgrade = plan.Downgraded
		a.WallFloor = plan.Floor
		a.DowngradedFrom = plan.DowngradedFrom
		emitWallNoticeSteps(obs, plan)
	}

	if a.In == "" {
		layerReq := simpleLayerRequest(req, a, explicitWall)
		effectiveFloor := firstNonEmpty(prep.WallPlan.Floor, a.WallFloor, prep.Host.WallFloor)
		layerPrep, lerr := e.resolveSessionLayers(cctx, clientConnOf(conn), prep.Host, rawSettings, layerReq, prep.Resources, effectiveFloor, obs)
		if lerr != nil {
			return lerr
		}
		applyMergedPolicyToNewArgs(&a, layerPrep)
		prep.Layers = layerPrep
	}

	if a.Secrets == nil {
		if req.PreFetchedSecrets != nil {
			a.Secrets = req.PreFetchedSecrets
		} else {
			vals, serr := e.fetchSimpleSecrets(cctx, prep.Host, settings, req)
			if serr != nil {
				return serr
			}
			a.Secrets = vals
		}
	}
	prep.Args = a
	return nil
}

func simpleLayerRequest(req StartSessionRequest, a client.NewArgs, explicitWall string) StartSessionRequest {
	lr := req
	lr.Dir = firstNonEmpty(req.Dir, a.Cwd)
	lr.Wall = explicitWall
	lr.Downgrade = req.Downgrade || a.Downgrade
	lr.Preset = firstNonEmpty(req.Preset, a.Preset)
	lr.Profile = firstNonEmpty(req.Profile, a.Profile)
	lr.Image = firstNonEmpty(req.Image, a.Image)
	lr.Docker = req.Docker || a.Docker
	lr.KeepSystem = req.KeepSystem || a.KeepSystem
	if len(lr.Allow) == 0 && len(a.NetworkAllow) > 0 {
		lr.Allow = a.NetworkAllow
	}
	if len(lr.Deny) == 0 && len(a.NetworkDeny) > 0 {
		lr.Deny = a.NetworkDeny
	}
	return lr
}

func (e *Engine) fetchSimpleSecrets(ctx context.Context, h client.Host, settings client.Settings, req StartSessionRequest) (map[string]api.Secret, error) {
	if names := client.SecretNames(h, nil); len(names) > 0 {
		if err := client.CheckPlainSecretsNotSSHKeys(settings, names); err != nil {
			return nil, err
		}
		if err := client.CheckSecretGrant(settings, h, names); err != nil {
			return nil, err
		}
	}
	if req.FetchSecrets != nil {
		return req.FetchSecrets(ctx, h)
	}
	return client.FetchSecrets(ctx, settings, client.SecretNames(h, nil), req.Terminal.SecretTTY)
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
	auth, wallResolved, err := e.resolvePreDialStart(ctx, prep, settings, askedWall, earlyRepoOrigin, deferWallForRuntime, obs)
	if err != nil {
		return err
	}

	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, owned, err := e.ensureStartConn(dctx, prep.Host, req)
	if err != nil {
		return err
	}
	prep.Conn, prep.OwnedConn = conn, owned

	cc := clientConnOf(conn)
	if cc != nil && req.AutoCandidate == nil {
		client.DrainPendingPolicyForHost(dctx, prep.Host, cc, nil)
	}
	if deferWallForRuntime && cc != nil && cc.HasFeature("runtime") {
		if err := e.ensureCandidateRuntime(ctx, dctx, cc, prep.Host, *req.AutoCandidate, req, obs); err != nil {
			return err
		}
	}
	if !wallResolved {
		dp, rerr := e.resolvePostDialStart(dctx, prep, conn, cc, settings, askedWall, earlyRepoOrigin, &auth, obs)
		if dp != nil {
			prep.DowngradePrompt = dp
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
	emitWallNoticeSteps(obs, auth.wallPlan)
	return e.finalizeFullStart(ctx, dctx, prep, cc, settings, rawSettings, &auth, obs)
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
) (resolvedStartAuth, bool, error) {
	req := prep.Req
	var auth resolvedStartAuth
	wallResolved := req.In != "" || req.WallResolved
	if !wallResolved && !deferWallForRuntime && (askedWall == "plain" || strings.TrimSpace(prep.Host.WallFloor) != "") {
		plan, err := client.ResolveWallByName(prep.Host, settings, askedWall, req.Downgrade, nil)
		if err != nil {
			return auth, false, err
		}
		auth.wallPlan = plan
		wallResolved = true
	}
	if wallResolved {
		sk, vals, binds, err := e.resolveSessionSecrets(ctx, settings, &prep.Host, nil, req, auth.wallPlan.Level, earlyRepoOrigin, obs)
		if err != nil {
			return auth, false, err
		}
		auth.sshKeyNames, auth.values, auth.secretBinds = sk, vals, binds
	}
	return auth, wallResolved, nil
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
		if err := prepareSessionImage(ctx, cc, settings, auth.wallPlan.Level, req.In, &a, obs); err != nil {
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
		if err := applyInSession(dctx, cc, prep.Host.Name, req, &a); err != nil {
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
