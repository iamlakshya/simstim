package engine

import (
	"context"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// StartSessionRequest describes one session start across the CLI, launcher,
// stdio API and MCP adapters (decision 0066).
type StartSessionRequest struct {
	// Target host and optional pre-opened connection. When Conn is nil, the
	// engine dials Host (or resolves HostName via Store) and owns closing it.
	Host            client.Host
	HostName        string
	Conn            SessionConn
	DialInteractive bool

	// Settings and RawSettings override loading config.toml from Store when
	// non-nil.
	Settings    *client.Settings
	RawSettings *client.Settings

	// Optional pre-populated NewArgs used by adapters (such as the launcher)
	// that carry state across question retries.
	BaseArgs *client.NewArgs

	// Session identity, working directory and program.
	Agent            string
	AgentExplicit    bool
	AgentArgs        []string
	Continue         bool
	Argv             []string
	InitialArgv      []string
	Dir              string
	DirExplicit      bool
	MakeFolder       bool
	Name             string
	Worktree         bool
	Base             string
	Inline           bool
	Task             string
	RemoveOnExit     bool
	RemoveWaitAttach bool

	// Sandbox wall, policy layers, image, --in and setup-script policy.
	Wall         string
	Downgrade    bool
	WallResolved bool
	Preset       string
	Profile      string
	Allow        []string
	Deny         []string
	Sets         []string
	Mounts       []string
	Includes     []string
	Image        string
	KeepSystem   bool
	Docker       bool
	In           string
	Setup        string

	// P1.14 sizing, environment, copy-in and seed staging inputs.
	Resources     *StartSessionResources
	SkipResources bool
	CPUs          int
	CPUsSet       bool
	Memory        int64
	MemorySet     bool
	EnvFlags      []string
	EnvFiles      []string
	CopyFlags     []string
	SeedDirs      []string
	SeedDirty     bool

	// Secrets and SSH keys. PreFetchedSecrets avoids re-fetching across
	// non-blocking question retries.
	Secrets           []string
	Expose            []string
	SSHKeys           []string
	PreFetchedSecrets map[string]api.Secret
	SecretBinds       map[string]api.SecretBind

	// Automatic placement metadata (optional).
	Need          *api.Need
	PlacedBy      string
	PlaceReason   string
	AutoCandidate *client.Candidate
	AutoBaseNeed  *api.Need

	// Trust-answer state carried across retries, and ReturnQuestions mode for
	// non-blocking adapters (Bubble Tea launcher, multi-round-trip protocols).
	SetupAnswers       client.SetupAnswers
	SetupAnswered      bool
	GrantAnswers       client.GrantAnswers
	GrantAnswered      bool
	ReturnQuestions    bool
	SkipRuntimeUpgrade bool
	SkipRemember       bool
	SkipImagePrepare   bool
	Interactive        bool
	// HostLockHeld tells PrepareSessionStart that the caller already holds an
	// exclusive Store.LockHost for Host.Name (such as `new --machine`).
	HostLockHeld bool

	// Terminal geometry and identity supplied by the adapter.
	Terminal Terminal

	// Optional adapter/test seams. Nil fields use standard Store/client paths.
	ProbeWall         func(context.Context) (string, error)
	FetchSecrets      func(context.Context, client.Host) (map[string]api.Secret, error)
	LoadSetupAnswers  func(string) client.SetupAnswers
	LoadGrantAnswers  func(string) client.GrantAnswers
	RememberSetup     func(context.Context, string, string, bool, string) (*client.UserError, error)
	RememberGrants    func(context.Context, string, string, string, map[string]bool) (*client.UserError, error)
	ResolveInSession  func(context.Context, *client.Conn, string, string) (string, error)
	ResolveRepoOrigin func(context.Context, *client.Conn, string) string
	RuntimeManifest   func() api.RuntimeManifest
}

// StartSessionResult is returned by StartSession, StartPreparedSession and
// CreateSession.
type StartSessionResult struct {
	Host            client.Host
	Session         *client.Session
	WallPlan        client.WallPlan
	ResolvedArgs    client.NewArgs
	SetupAnswers    client.SetupAnswers
	SetupAnswered   bool
	GrantAnswers    client.GrantAnswers
	GrantAnswered   bool
	SetupWarning    *client.UserError
	GrantWarning    *client.UserError
	DowngradePrompt *DowngradePrompt
}

// PreparedSessionStart holds a resolved host connection, NewArgs and staged
// resources ready to create one or more sessions (such as `new --count`).
// Callers must call Close when done.
type PreparedSessionStart struct {
	Host            client.Host
	Conn            SessionConn
	OwnedConn       bool
	Args            client.NewArgs
	WallPlan        client.WallPlan
	Resources       *StartSessionResources
	OwnedResources  bool
	Layers          *preparedLayers
	Req             StartSessionRequest
	Settings        client.Settings
	DowngradePrompt *DowngradePrompt
	unlockHost      func()
}

// Close releases any connection, host lock and temporary seed bundles owned by p.
func (p *PreparedSessionStart) Close() {
	if p == nil {
		return
	}
	if p.OwnedConn && p.Conn != nil {
		p.Conn.Close()
		p.Conn = nil
	}
	if p.OwnedResources && p.Resources != nil {
		p.Resources.Cleanup()
		p.Resources = nil
	}
	if p.unlockHost != nil {
		p.unlockHost()
		p.unlockHost = nil
	}
}

// StartSession resolves host, wall, policy layers, secrets, image pin and
// laptop staging resources, then starts one session through the shared engine
// core (decision 0066).
func (e *Engine) StartSession(ctx context.Context, req StartSessionRequest, obs Observer) (*StartSessionResult, error) {
	prep, err := e.PrepareSessionStart(ctx, req, obs)
	if err != nil {
		return nil, err
	}
	defer prep.Close()
	return e.StartPreparedSession(ctx, prep, nil, obs)
}

// PrepareSessionStart performs all pre-create session setup (validation,
// settings, resources, wall resolution, secrets, dial, layers and image pin)
// and returns a handle that can start one or many sessions.
func (e *Engine) PrepareSessionStart(ctx context.Context, req StartSessionRequest, obs Observer) (*PreparedSessionStart, error) {
	obs = SafeObserver(obs)
	req = normalizeStartRequest(req)
	if err := client.CheckSessionName(req.Name); err != nil {
		return nil, err
	}
	settings, rawSettings, err := e.resolveStartSettings(req)
	if err != nil {
		return nil, err
	}
	h, err := e.resolveStartHost(ctx, req, rawSettings)
	if err != nil {
		return nil, err
	}
	var unlockHost func()
	if h.IsSessionMachine() && !req.HostLockHeld {
		unlockHost, err = e.store.LockHostShared(e.clientCtx(ctx), h.Name)
		if err != nil {
			return nil, err
		}
		req.HostLockHeld = true
	}

	prep := &PreparedSessionStart{Host: h, Req: req, Settings: settings, unlockHost: unlockHost}
	fail := func(err error) (*PreparedSessionStart, error) {
		prep.Close()
		return nil, err
	}

	if err := e.prepareResourcesForStart(ctx, prep, settings, rawSettings, obs); err != nil {
		return fail(err)
	}
	if err := e.prepareFullStart(ctx, prep, settings, rawSettings, obs); err != nil {
		return fail(err)
	}
	return prep, nil
}

// StartPreparedSession creates one session from a PreparedSessionStart,
// applying an optional per-session mutation (such as setting the numbered name
// in `new --count` or placeholder argv in non-TTY exec).
func (e *Engine) StartPreparedSession(ctx context.Context, prep *PreparedSessionStart, mutate func(*client.NewArgs), obs Observer) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	if prep.DowngradePrompt != nil {
		return &StartSessionResult{
			Host:            prep.Host,
			WallPlan:        prep.WallPlan,
			ResolvedArgs:    prep.Args,
			DowngradePrompt: prep.DowngradePrompt,
		}, nil
	}
	a := prep.Args
	if mutate != nil {
		mutate(&a)
	}
	res, err := e.startWithResources(ctx, prep.Conn, prep.Host, a, prep.Resources, prep.Req, obs)
	if res != nil {
		res.WallPlan = prep.WallPlan
	}
	if err != nil {
		return res, err
	}
	if !prep.Req.SkipRemember && res.Session != nil {
		e.store.RememberSession(prep.Host.Name, *res.Session)
	}
	if res.Session != nil {
		e.EmitLaptopEvent(ctx, prep.Settings, client.HookInput{
			Event:   client.LaptopHookStart,
			Host:    prep.Host.Name,
			Session: client.HookSession(*res.Session),
		})
	}
	return res, nil
}

func (e *Engine) resolveStartHost(ctx context.Context, req StartSessionRequest, rawSettings client.Settings) (client.Host, error) {
	if req.Host.Name != "" {
		return req.Host, nil
	}
	if req.HostName != "" {
		return e.store.FindHost(req.HostName)
	}
	resolved, err := e.resolveStartTarget(ctx, "", req, rawSettings)
	if err != nil {
		return client.Host{}, err
	}
	if resolved.Auto {
		return client.Host{}, &Error{
			Code:    "host_needed",
			Kind:    client.KindUsage,
			Message: "host resolution returned auto; pick a host before calling StartSession",
			Try:     Try{Text: "Specify a host name or run automatic placement first."},
		}
	}
	return resolved.Host, nil
}

func extractSetHostRule(sets []string) (any, error) {
	var tmp api.Layer
	var set bool
	for _, expr := range sets {
		key, _, ok := strings.Cut(expr, "=")
		if !ok || strings.ToLower(strings.TrimSpace(key)) != "sandbox.host" {
			continue
		}
		if err := client.ApplySetOverride(&tmp, expr); err != nil {
			return nil, err
		}
		set = true
	}
	if !set || tmp.Sandbox == nil || len(tmp.Sandbox.Host) == 0 {
		return nil, nil
	}
	if len(tmp.Sandbox.Host) == 1 {
		return tmp.Sandbox.Host[0], nil
	}
	return tmp.Sandbox.Host, nil
}

func (e *Engine) resolveStartSettings(req StartSessionRequest) (client.Settings, client.Settings, error) {
	if req.Settings != nil {
		raw := *req.Settings
		if req.RawSettings != nil {
			raw = *req.RawSettings
		}
		return *req.Settings, raw, nil
	}
	return e.store.LoadSettingsPairStrict()
}

// PrepareStartResourcesForRequest applies early merged policy overrides
// (--set, --profile, and matching [repos."..."] layers) for req before staging
// --copy, --seed and --env resources.
func (e *Engine) PrepareStartResourcesForRequest(ctx context.Context, req StartSessionRequest, obs Observer) (*StartSessionResources, error) {
	settings, rawSettings, err := e.resolveStartSettings(req)
	if err != nil {
		return nil, err
	}
	effSettings, effHost, err := e.earlyMergedResourceSettings(ctx, req.Host, settings, rawSettings, req)
	if err != nil {
		return nil, err
	}
	return e.PrepareStartResources(ctx, effHost, effSettings, StartResourceOptions{
		Dir:         req.Dir,
		DirExplicit: req.DirExplicit,
		Worktree:    req.Worktree,
		CPUs:        req.CPUs,
		CPUsSet:     req.CPUsSet,
		Memory:      req.Memory,
		MemorySet:   req.MemorySet,
		EnvFlags:    req.EnvFlags,
		EnvFiles:    req.EnvFiles,
		CopyFlags:   req.CopyFlags,
		SeedDirs:    req.SeedDirs,
		SeedDirty:   req.SeedDirty,
	}, obs)
}

func (e *Engine) prepareResourcesForStart(ctx context.Context, prep *PreparedSessionStart, settings, rawSettings client.Settings, obs Observer) error {
	if prep.Req.Resources != nil {
		prep.Resources = prep.Req.Resources
		return nil
	}
	if prep.Req.SkipResources || prep.Req.In != "" || (prep.Req.BaseArgs != nil && prep.Req.BaseArgs.In != "") {
		return nil
	}
	req := prep.Req
	req.Host = prep.Host
	sCopy, rawCopy := settings, rawSettings
	req.Settings = &sCopy
	req.RawSettings = &rawCopy
	res, err := e.PrepareStartResourcesForRequest(ctx, req, obs)
	if err != nil {
		return err
	}
	prep.Resources = res
	prep.OwnedResources = true
	return nil
}
