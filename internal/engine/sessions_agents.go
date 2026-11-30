package engine

import (
	"context"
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

	repoOrigin := ""
	if plan != nil {
		repoOrigin = seedRepoOrigin(plan.Resources)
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
	conn, wallPlan, sshKeyNames, values, secretBinds, host, err := e.dialAndResolveAgentStart(ctx, req.Host, req.Settings, startReq, repoOrigin, obs)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	emitWallNoticeSteps(obs, wallPlan)
	cwd, name := "~", req.DefaultName
	if plan != nil && plan.Cwd != "" {
		cwd = plan.Cwd
	}
	if plan != nil && plan.DefaultName != "" {
		name = plan.DefaultName
	}
	effUnknown, clsCfg := resolveAgentFolderClassifier(req.Settings, repoOrigin)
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
		NetworkUnknown: effUnknown,
		Classifier:     clsCfg,
		Need:           needPtr,
		PlacedBy:       req.PlacedBy,
		PlaceReason:    req.PlaceReason,
	}, req.Terminal, req.Settings)
	if plan != nil && plan.PrepareArgs != nil {
		plan.PrepareArgs(&newArgs)
	}

	var sess *client.Session
	if plan != nil && plan.StartSession != nil {
		sess, err = plan.StartSession(ctx, clientConnOf(conn), host, newArgs)
		if err != nil {
			return nil, EnrichStartFailedError(host.Name, err)
		}
	} else {
		var res *StartSessionResources
		if plan != nil {
			res = plan.Resources
		}
		created, cerr := e.startWithResources(ctx, conn, host, newArgs, res, startReq, obs)
		if cerr != nil {
			return created, cerr
		}
		sess = created.Session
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

func (e *Engine) dialAndResolveAgentStart(
	ctx context.Context,
	h client.Host,
	settings client.Settings,
	req StartSessionRequest,
	repoOrigin string,
	obs Observer,
) (SessionConn, client.WallPlan, []string, map[string]api.Secret, map[string]api.SecretBind, client.Host, error) {
	wallLevel := req.Wall
	if req.AutoCandidate != nil && req.AutoBaseNeed != nil {
		wallLevel = client.ResolveAutoStartWall(*req.AutoCandidate, *req.AutoBaseNeed)
	}
	deferWallForRuntime := req.AutoCandidate != nil && req.AutoCandidate.NeedsRuntime

	var wallPlan client.WallPlan
	var sshKeyNames []string
	var values map[string]api.Secret
	var secretBinds map[string]api.SecretBind
	var err error
	wallResolved := false
	if !deferWallForRuntime && (wallLevel == "plain" || strings.TrimSpace(h.WallFloor) != "") {
		wallPlan, err = client.ResolveWallByName(h, settings, wallLevel, false, nil)
		if err != nil {
			return nil, wallPlan, nil, nil, nil, h, err
		}
		sshKeyNames, values, secretBinds, err = e.resolveSessionSecrets(ctx, settings, &h, nil, req, wallPlan.Level, repoOrigin, obs)
		if err != nil {
			return nil, wallPlan, nil, nil, nil, h, err
		}
		wallResolved = true
	}

	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, err := e.dialSession(dctx, h, true)
	if err != nil {
		return nil, wallPlan, nil, nil, nil, h, err
	}
	cc := clientConnOf(conn)
	if deferWallForRuntime && cc != nil && cc.HasFeature("runtime") {
		if rerr := e.ensureCandidateRuntime(ctx, dctx, cc, h, *req.AutoCandidate, req, obs); rerr != nil {
			conn.Close()
			return nil, wallPlan, nil, nil, nil, h, rerr
		}
	}
	if !wallResolved {
		wallPlan, err = client.ResolveWallByName(h, settings, wallLevel, false, func() (string, error) {
			return probeSessionWallFloor(dctx, conn, req.ProbeWall)
		})
		if err != nil {
			conn.Close()
			return nil, wallPlan, nil, nil, nil, h, err
		}
		sshKeyNames, values, secretBinds, err = e.resolveSessionSecrets(dctx, settings, &h, cc, req, wallPlan.Level, repoOrigin, obs)
		if err != nil {
			conn.Close()
			return nil, wallPlan, nil, nil, nil, h, err
		}
	}
	return conn, wallPlan, sshKeyNames, values, secretBinds, h, nil
}

func resolveAgentFolderClassifier(settings client.Settings, repoOrigin string) (string, *api.ClassifierConfig) {
	effUnknown, effCls := client.ResolveEffectiveClassifier(settings, "", repoOrigin)
	if effUnknown == "classify" || effCls.Judge != "" || effCls.Endpoint != "" || effCls.Command != "" {
		cp := effCls
		return effUnknown, &cp
	}
	return effUnknown, nil
}
