package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// normalizeStartRequest folds pre-populated BaseArgs fields (such as those
// carried by launcher retries) into req once so every start flows through
// prepareFullStart, with explicit fields on req taking precedence.
func normalizeStartRequest(req StartSessionRequest) StartSessionRequest {
	if req.BaseArgs == nil {
		return req
	}
	a := *req.BaseArgs
	normalizeStartLaunchFields(&req, a)
	normalizeStartSandboxFields(&req, a)
	normalizeStartMetadataFields(&req, a)
	return req
}

func normalizeStartLaunchFields(req *StartSessionRequest, a client.NewArgs) {
	req.Agent = fallbackString(req.Agent, a.Agent)
	req.AgentArgs = fallbackStrings(req.AgentArgs, a.AgentArgs)
	req.Continue = req.Continue || a.Continue
	req.Argv = fallbackStrings(req.Argv, a.Argv)
	req.InitialArgv = fallbackStrings(req.InitialArgv, a.InitialArgv)
	req.Name = fallbackString(req.Name, a.Name)
	req.Dir = fallbackString(req.Dir, a.Cwd)
	req.MakeFolder = req.MakeFolder || a.MakeFolder
	req.Worktree = req.Worktree || a.Worktree
	req.Base = fallbackString(req.Base, a.Base)
	req.Inline = req.Inline || a.Inline
	req.Task = fallbackString(req.Task, a.Task)
	req.RemoveOnExit = req.RemoveOnExit || a.RemoveOnExit
	req.RemoveWaitAttach = req.RemoveWaitAttach || a.RemoveWaitAttach
}

func normalizeStartSandboxFields(req *StartSessionRequest, a client.NewArgs) {
	req.Wall = fallbackString(req.Wall, a.Wall)
	req.Downgrade = req.Downgrade || a.Downgrade
	req.Preset = fallbackString(req.Preset, a.Preset)
	req.Profile = fallbackString(req.Profile, a.Profile)
	req.Allow = fallbackStrings(req.Allow, a.NetworkAllow)
	req.Deny = fallbackStrings(req.Deny, a.NetworkDeny)
	req.Expose = fallbackStrings(req.Expose, a.ExposedSecrets)
	req.SSHKeys = fallbackStrings(req.SSHKeys, a.SSHKeys)
	req.Image = fallbackString(req.Image, a.Image)
	req.KeepSystem = req.KeepSystem || a.KeepSystem
	req.Docker = req.Docker || a.Docker
	req.In = fallbackString(req.In, a.In)
	req.Setup = fallbackString(req.Setup, a.Setup)
	if !req.CPUsSet && req.CPUs == 0 && a.CPUs > 0 {
		req.CPUs = a.CPUs
		req.CPUsSet = true
	}
	if !req.MemorySet && req.Memory == 0 && a.MemoryMax > 0 {
		req.Memory = a.MemoryMax
		req.MemorySet = true
	}
}

func normalizeStartMetadataFields(req *StartSessionRequest, a client.NewArgs) {
	if req.PreFetchedSecrets == nil && a.Secrets != nil {
		req.PreFetchedSecrets = a.Secrets
	}
	if req.SecretBinds == nil && a.SecretBinds != nil {
		req.SecretBinds = a.SecretBinds
	}
	if req.Need == nil && a.Need != nil {
		cp := *a.Need
		req.Need = &cp
	}
	req.PlacedBy = fallbackString(req.PlacedBy, a.PlacedBy)
	req.PlaceReason = fallbackString(req.PlaceReason, a.PlaceReason)
	if req.Terminal.Cols == 0 {
		req.Terminal.Cols = a.Cols
	}
	if req.Terminal.Rows == 0 {
		req.Terminal.Rows = a.Rows
	}
	req.Terminal.Term = fallbackString(req.Terminal.Term, a.Term)
	req.Terminal.ColorTerm = fallbackString(req.Terminal.ColorTerm, a.ColorTerm)
	req.Terminal.TermProgram = fallbackString(req.Terminal.TermProgram, a.TermProgram)
	req.Terminal.TermProgramVersion = fallbackString(req.Terminal.TermProgramVersion, a.TermProgramVersion)
}

func fallbackString(cur, base string) string {
	if cur != "" {
		return cur
	}
	return base
}

func fallbackStrings(cur, base []string) []string {
	if len(cur) > 0 || len(base) == 0 {
		return cur
	}
	return slices.Clone(base)
}

func (e *Engine) prepareFullStart(ctx context.Context, prep *PreparedSessionStart, settings, rawSettings client.Settings, obs Observer) error {
	req := prep.Req
	askedWall, err := e.resolveAskedWall(prep, rawSettings)
	if err != nil {
		return err
	}
	earlyRepoOrigin := seedRepoOrigin(prep.Resources)
	deferWallForRuntime := req.AutoCandidate != nil && req.AutoCandidate.NeedsRuntime
	wallPlan, wallResolved, dp, err := e.resolvePreDialWall(ctx, prep, settings, askedWall, deferWallForRuntime)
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
	if derr := e.drainPendingPolicyOnStart(ctx, prep.Host, cc); derr != nil {
		return derr
	}
	if deferWallForRuntime && cc != nil && cc.HasFeature("runtime") {
		if err := e.ensureCandidateRuntime(ctx, cc, prep.Host, *req.AutoCandidate, req, obs); err != nil {
			return err
		}
	}
	prepCtx, prepCancel := context.WithTimeout(ctx, 60*time.Second)
	defer prepCancel()
	if !wallResolved {
		plan, dp, rerr := resolveWallWithMemoProbe(prepCtx, conn, prep.Host, settings, askedWall, req.Downgrade, req.ReturnQuestions, req.ProbeWall)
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
		wallPlan = plan
	}
	return e.finalizeFullStart(ctx, prepCtx, prep, conn, settings, rawSettings, wallPlan, earlyRepoOrigin, obs)
}

func (e *Engine) drainPendingPolicyOnStart(ctx context.Context, h client.Host, cc *client.Conn) error {
	if cc == nil {
		return nil
	}
	drainCtx, drainCancel := context.WithTimeout(e.clientCtx(ctx), 60*time.Second)
	defer drainCancel()
	if _, _, derr := client.DrainPendingPolicyForHost(drainCtx, h, cc, nil); derr != nil {
		return FromError(derr)
	}
	return nil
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

func (e *Engine) resolvePreDialWall(
	ctx context.Context,
	prep *PreparedSessionStart,
	settings client.Settings,
	askedWall string,
	deferWallForRuntime bool,
) (client.WallPlan, bool, *DowngradePrompt, error) {
	req := prep.Req
	var wallPlan client.WallPlan
	wallResolved := req.In != "" || req.WallResolved
	if req.WallResolved {
		if req.BaseArgs != nil {
			wallPlan = client.WallPlan{
				Level:          firstNonEmpty(req.Wall, req.BaseArgs.Wall),
				Downgraded:     req.BaseArgs.Downgrade || req.Downgrade,
				Floor:          req.BaseArgs.WallFloor,
				DowngradedFrom: req.BaseArgs.DowngradedFrom,
			}
		} else {
			wallPlan = client.WallPlan{
				Level:      req.Wall,
				Downgraded: req.Downgrade,
			}
		}
	}
	if !wallResolved && !deferWallForRuntime && (askedWall == "plain" || strings.TrimSpace(prep.Host.WallFloor) != "") {
		plan, dp, err := resolveWallWithMemoProbe(ctx, nil, prep.Host, settings, askedWall, req.Downgrade, req.ReturnQuestions, nil)
		if dp != nil {
			return wallPlan, false, dp, nil
		}
		if err != nil {
			return wallPlan, false, nil, err
		}
		wallPlan = plan
		wallResolved = true
	}
	return wallPlan, wallResolved, nil, nil
}

func (e *Engine) finalizeFullStart(
	ctx, dctx context.Context,
	prep *PreparedSessionStart,
	conn SessionConn,
	settings, rawSettings client.Settings,
	wallPlan client.WallPlan,
	earlyRepoOrigin string,
	obs Observer,
) error {
	req := prep.Req
	layerPrep, err := e.resolveSessionLayers(dctx, conn, prep.Host, rawSettings, req, prep.Resources, wallPlan.Floor, obs)
	if err != nil {
		return err
	}
	if err := e.reconcileSessionWallAndResources(dctx, conn, prep.Host, settings, req, &wallPlan, prep.Resources, layerPrep); err != nil {
		return err
	}
	emitWallNoticeSteps(obs, wallPlan)
	sshKeyNames, values, secretBinds, err := e.resolveSessionSecrets(dctx, settings, &prep.Host, conn, req, wallPlan.Level, layerPrep, earlyRepoOrigin, obs)
	if err != nil {
		return err
	}
	a := e.buildNewArgsForStart(req, settings, wallPlan, sshKeyNames, values, secretBinds)
	applyMergedPolicyToNewArgs(&a, layerPrep)
	if !req.SkipImagePrepare {
		if err := prepareSessionImage(e.clientCtx(ctx), conn, settings, wallPlan.Level, req.In, &a, obs); err != nil {
			return err
		}
	}
	if prep.Host.IsSessionMachine() {
		applySessionMachineSecrets(&a)
	}
	if len(req.Argv) > 0 {
		a.Argv = req.Argv
	}
	if len(req.InitialArgv) > 0 {
		a.InitialArgv = req.InitialArgv
	}
	if req.In != "" {
		if err := applyInSession(dctx, prep.Conn, prep.Host.Name, req, &a); err != nil {
			return err
		}
	}
	if req.Setup != "" {
		a.Setup = req.Setup
	}
	prep.Args, prep.WallPlan, prep.Layers = a, wallPlan, layerPrep
	return nil
}

func prepareSessionImage(ctx context.Context, conn SessionConn, settings client.Settings, wallLevel, inSession string, a *client.NewArgs, obs Observer) error {
	if inSession != "" || wallLevel == "" || wallLevel == api.LevelNone || wallLevel == "plain" || strings.TrimSpace(a.Image) == "" {
		return nil
	}
	preparer, ok := connCap[sessionImagePreparer](conn)
	if !ok {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	pin, err := preparer.PrepareSessionImage(pctx, settings, a.Image)
	if err != nil {
		return err
	}
	if pin.NewlyPinned {
		emitSayStep(obs, "session.image_pinned", fmt.Sprintf("Pinned %s to %s.", pin.Ref, shortDigest(pin.Digest)))
	}
	pin.ApplyToNewArgs(a)
	return nil
}

func shortDigest(digest string) string {
	d := strings.TrimPrefix(digest, "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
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
