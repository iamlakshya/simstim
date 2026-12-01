package engine

import (
	"context"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// normalizeStartRequest folds pre-populated BaseArgs fields (such as those
// carried by launcher retries) into req once so every start flows through
// prepareFullStart.
func normalizeStartRequest(req StartSessionRequest) StartSessionRequest {
	if req.BaseArgs == nil {
		return req
	}
	a := *req.BaseArgs
	if req.Agent == "" {
		req.Agent = a.Agent
	}
	if req.Name == "" {
		req.Name = a.Name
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
	if req.PreFetchedSecrets == nil && a.Secrets != nil {
		req.PreFetchedSecrets = a.Secrets
	}
	if req.SecretBinds == nil && a.SecretBinds != nil {
		req.SecretBinds = a.SecretBinds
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
	if req.WallResolved {
		if req.BaseArgs != nil {
			auth.wallPlan = client.WallPlan{
				Level:          firstNonEmpty(req.BaseArgs.Wall, req.Wall),
				Downgraded:     req.BaseArgs.Downgrade || req.Downgrade,
				Floor:          req.BaseArgs.WallFloor,
				DowngradedFrom: req.BaseArgs.DowngradedFrom,
			}
		} else {
			auth.wallPlan = client.WallPlan{
				Level:      req.Wall,
				Downgraded: req.Downgrade,
			}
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
