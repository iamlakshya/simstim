package engine

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// AgentFolderSessionRequest configures `<tool> run <agent>` session startup
// for a laptop folder (decision 0061, decision 0063, decision 0066).
type AgentFolderSessionRequest struct {
	Host            client.Host
	Settings        client.Settings
	RawSettings     *client.Settings
	Agent           agents.Agent
	LaptopDir       string
	DefaultName     string
	WallLevel       string
	SetupMode       string
	Continue        bool
	AgentArgs       []string
	PlacedBy        string
	PlaceReason     string
	AutoCandidate   *client.Candidate
	AutoBaseNeed    *api.Need
	Terminal        Terminal
	Interactive     bool
	Hooks           *LocalHooks
	RuntimeManifest func() api.RuntimeManifest
}

// StartAgentFolderSession prepares laptop folder mirroring via LocalHooks,
// resolves wall and secrets through the shared session pipeline, builds
// NewArgs with terminal geometry, starts the session and remembers it.
func (e *Engine) StartAgentFolderSession(ctx context.Context, req AgentFolderSessionRequest, obs Observer) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	hooks := e.hooks
	if req.Hooks != nil && req.Hooks.PrepareMirror != nil {
		hooks.PrepareMirror = req.Hooks.PrepareMirror
	}
	var plan *MirrorPlan
	var err error
	if hooks.PrepareMirror != nil {
		plan, err = hooks.PrepareMirror(ctx, obs, req.Host, req.Settings, req.Agent, req.LaptopDir)
		if err != nil {
			return nil, err
		}
		defer plan.CleanupPlan()
	}

	repoOrigin, cwd, name := resolveAgentFolderPlanMetadata(req, plan)
	if err := client.CheckSessionName(name); err != nil {
		return nil, err
	}
	startReq := StartSessionRequest{
		Host:            req.Host,
		Agent:           req.Agent.Kind,
		Wall:            req.WallLevel,
		AutoCandidate:   req.AutoCandidate,
		AutoBaseNeed:    req.AutoBaseNeed,
		Terminal:        req.Terminal,
		Interactive:     req.Interactive,
		DialInteractive: true,
		RuntimeManifest: req.RuntimeManifest,
	}
	conn, wallPlan, host, err := e.dialAndResolveAgentStart(ctx, req.Host, req.Settings, startReq, obs)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	rawSettings, err := e.resolveAgentFolderRawSettings(req)
	if err != nil {
		return nil, err
	}
	repoOrigin, err = e.resolveAgentFolderRepoOrigin(ctx, req, rawSettings, repoOrigin)
	if err != nil {
		return nil, err
	}
	var planRes *StartSessionResources
	if plan != nil {
		planRes = plan.Resources
	}
	layerReq := startReq
	layerReq.Downgrade = wallPlan.Downgraded
	layerPrep, err := e.prepareSessionLayers(host, rawSettings, layerReq, repoOrigin, wallPlan.Floor, obs)
	if err != nil {
		return nil, err
	}
	if err := e.reconcileSessionWallAndResources(ctx, conn, host, req.Settings, layerReq, &wallPlan, planRes, layerPrep); err != nil {
		return nil, err
	}
	emitWallNoticeSteps(obs, wallPlan)
	sshKeyNames, values, secretBinds, err := e.resolveSessionSecrets(ctx, req.Settings, &host, conn, layerReq, wallPlan.Level, layerPrep, repoOrigin, obs)
	if err != nil {
		return nil, err
	}
	newArgs := buildAgentFolderNewArgs(req, cwd, name, wallPlan, sshKeyNames, values, secretBinds, layerPrep)
	if err := prepareSessionImage(e.clientCtx(ctx), conn, req.Settings, wallPlan.Level, "", &newArgs, obs); err != nil {
		return nil, err
	}
	if host.IsSessionMachine() {
		applySessionMachineSecrets(&newArgs)
	}
	if plan != nil && plan.PrepareArgs != nil {
		plan.PrepareArgs(&newArgs)
	}

	sess, created, err := e.launchAgentFolderSession(ctx, conn, host, newArgs, planRes, startReq, plan, obs)
	if err != nil {
		return created, err
	}
	if sess != nil {
		e.store.RememberSession(host.Name, *sess)
		e.EmitLaptopEvent(ctx, req.Settings, client.HookInput{
			Event:   client.LaptopHookStart,
			Host:    host.Name,
			Session: client.HookSession(*sess),
		})
	}
	return &StartSessionResult{
		Host:         host,
		Session:      sess,
		WallPlan:     wallPlan,
		ResolvedArgs: newArgs,
	}, nil
}

func resolveAgentFolderPlanMetadata(req AgentFolderSessionRequest, plan *MirrorPlan) (repoOrigin, cwd, name string) {
	cwd, name = "~", req.DefaultName
	if plan != nil {
		repoOrigin = seedRepoOrigin(plan.Resources)
		if plan.Cwd != "" {
			cwd = plan.Cwd
		}
		if plan.DefaultName != "" {
			name = plan.DefaultName
		}
	}
	return repoOrigin, cwd, name
}

func (e *Engine) resolveAgentFolderRepoOrigin(
	ctx context.Context,
	req AgentFolderSessionRequest,
	rawSettings client.Settings,
	repoOrigin string,
) (string, error) {
	if repoOrigin != "" || strings.TrimSpace(req.LaptopDir) == "" {
		return repoOrigin, nil
	}
	if len(rawSettings.Repos) == 0 && len(req.Settings.Repos) == 0 {
		return "", nil
	}
	return client.ResolveLaptopRepoOrigin(e.clientCtx(ctx), nil, req.LaptopDir)
}

func buildAgentFolderNewArgs(
	req AgentFolderSessionRequest,
	cwd, name string,
	wallPlan client.WallPlan,
	sshKeyNames []string,
	values map[string]api.Secret,
	secretBinds map[string]api.SecretBind,
	layerPrep *preparedLayers,
) client.NewArgs {
	var needPtr *api.Need
	if req.AutoCandidate != nil {
		need := req.AutoCandidate.Need
		if need.Memory == 0 && need.MinLevel == "" && req.AutoBaseNeed != nil {
			need = *req.AutoBaseNeed
		}
		needPtr = &need
	}
	newArgs := ApplyTerminalArgs(client.NewArgs{
		Agent:          req.Agent.Kind,
		AgentArgs:      req.AgentArgs,
		Continue:       req.Continue,
		Cwd:            cwd,
		Name:           name,
		Inline:         req.Settings.Agents.Inline,
		Setup:          req.SetupMode,
		Secrets:        values,
		SecretBinds:    secretBinds,
		SSHKeys:        sshKeyNames,
		Wall:           wallPlan.Level,
		Downgrade:      wallPlan.Downgraded,
		WallFloor:      wallPlan.Floor,
		DowngradedFrom: wallPlan.DowngradedFrom,
		Need:           needPtr,
		PlacedBy:       req.PlacedBy,
		PlaceReason:    req.PlaceReason,
	}, req.Terminal, req.Settings)
	applyMergedPolicyToNewArgs(&newArgs, layerPrep)
	return newArgs
}

func (e *Engine) launchAgentFolderSession(
	ctx context.Context,
	conn SessionConn,
	host client.Host,
	newArgs client.NewArgs,
	planRes *StartSessionResources,
	startReq StartSessionRequest,
	plan *MirrorPlan,
	obs Observer,
) (*client.Session, *StartSessionResult, error) {
	if plan != nil && plan.StartSession != nil {
		sess, err := plan.StartSession(ctx, clientConnOf(conn), host, newArgs)
		if err != nil {
			return nil, nil, EnrichStartFailedError(host.Name, err)
		}
		return sess, nil, nil
	}
	created, err := e.startWithResources(ctx, conn, host, newArgs, planRes, startReq, obs)
	if err != nil {
		return nil, created, err
	}
	return created.Session, nil, nil
}

func (e *Engine) resolveAgentFolderRawSettings(req AgentFolderSessionRequest) (client.Settings, error) {
	if req.RawSettings != nil {
		return *req.RawSettings, nil
	}
	if _, statErr := os.Stat(e.store.SettingsPath()); errors.Is(statErr, os.ErrNotExist) {
		return req.Settings, nil
	}
	raw, err := e.store.LoadSettingsRawStrict()
	if err != nil {
		return client.Settings{}, err
	}
	if raw.Lock == nil && req.Settings.Lock != nil {
		raw.Lock = req.Settings.Lock
	}
	if len(raw.Profiles) == 0 && len(req.Settings.Profiles) > 0 {
		raw.Profiles = req.Settings.Profiles
	}
	if len(raw.Repos) == 0 && len(req.Settings.Repos) > 0 {
		raw.Repos = req.Settings.Repos
	}
	if len(raw.Sandbox.SSHKeys) == 0 && len(req.Settings.Sandbox.SSHKeys) > 0 {
		raw.Sandbox.SSHKeys = req.Settings.Sandbox.SSHKeys
	}
	if len(raw.Sandbox.Secrets) == 0 && len(req.Settings.Sandbox.Secrets) > 0 {
		raw.Sandbox.Secrets = req.Settings.Sandbox.Secrets
	}
	return raw, nil
}

func (e *Engine) dialAndResolveAgentStart(
	ctx context.Context,
	h client.Host,
	settings client.Settings,
	req StartSessionRequest,
	obs Observer,
) (SessionConn, client.WallPlan, client.Host, error) {
	wallLevel := req.Wall
	if req.AutoCandidate != nil && req.AutoBaseNeed != nil {
		wallLevel = client.ResolveAutoStartWall(*req.AutoCandidate, *req.AutoBaseNeed)
	}
	deferWallForRuntime := req.AutoCandidate != nil && req.AutoCandidate.NeedsRuntime

	var wallPlan client.WallPlan
	var err error
	wallResolved := false
	if !deferWallForRuntime && (wallLevel == "plain" || strings.TrimSpace(h.WallFloor) != "") {
		wallPlan, err = client.ResolveWallByName(h, settings, wallLevel, false, nil)
		if err != nil {
			return nil, wallPlan, h, err
		}
		wallResolved = true
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 60*time.Second)
	conn, err := e.dialSession(dialCtx, h, true)
	dialCancel()
	if err != nil {
		return nil, wallPlan, h, err
	}
	cc := clientConnOf(conn)
	if derr := e.drainPendingPolicyOnStart(ctx, h, cc); derr != nil {
		conn.Close()
		return nil, wallPlan, h, derr
	}
	if deferWallForRuntime && cc != nil && cc.HasFeature("runtime") {
		if rerr := e.ensureCandidateRuntime(ctx, cc, h, *req.AutoCandidate, req, obs); rerr != nil {
			conn.Close()
			return nil, wallPlan, h, rerr
		}
	}
	if !wallResolved {
		prepCtx, prepCancel := context.WithTimeout(ctx, 60*time.Second)
		defer prepCancel()
		wallPlan, err = client.ResolveWallByName(h, settings, wallLevel, false, func() (string, error) {
			return probeSessionWallFloor(prepCtx, conn, req.ProbeWall)
		})
		if err != nil {
			conn.Close()
			return nil, wallPlan, h, err
		}
	}
	return conn, wallPlan, h, nil
}
