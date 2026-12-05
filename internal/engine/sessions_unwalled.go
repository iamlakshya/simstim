package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// UnwalledSessionRequest configures an intentionally unwalled session start
// (used by `agents install`, `agents login`, `setup` guided onboarding and the
// launcher's add-host wizard).
type UnwalledSessionRequest struct {
	Host              client.Host
	Conn              SessionConn
	DialInteractive   bool
	Args              client.NewArgs
	Settings          *client.Settings
	Terminal          Terminal
	ProbeWall         func(context.Context) (string, error)
	Timeout           time.Duration
	ValidateSessionID bool
}

// ApplyUnwalledDowngrade populates Wall="none", Downgrade=true, WallFloor and
// DowngradedFrom on a, probing the host's wall floor only when h.WallFloor is
// unset (cli-spec 12, isolation spec Q97). When probing fails on an unpinned
// host, it returns the probe error and records WallFloor as "unknown" instead
// of fabricating "none".
func ApplyUnwalledDowngrade(ctx context.Context, conn SessionConn, h client.Host, a *client.NewArgs, probeOverride func(context.Context) (string, error)) error {
	a.Wall = api.LevelNone
	a.Downgrade = true
	probed := ""
	if strings.TrimSpace(h.WallFloor) == "" && (conn != nil || probeOverride != nil) {
		lvl, err := probeSessionWallFloor(ctx, conn, probeOverride)
		if err != nil {
			a.WallFloor = "unknown"
			if client.IsSharedHost(h) {
				a.DowngradedFrom = api.LevelGVisor
			} else {
				a.DowngradedFrom = "unknown"
			}
			return fmt.Errorf("probe wall floor on %s: %w", h.Name, err)
		}
		probed = lvl
	}
	floor, from, err := client.DowngradeForNoneName(h, probed)
	if err != nil {
		return err
	}
	a.WallFloor, a.DowngradedFrom = floor, from
	return nil
}

// StartUnwalledSession starts an intentionally unwalled session (such as an
// agent installer or login session) through the shared engine path.
func (e *Engine) StartUnwalledSession(ctx context.Context, req UnwalledSessionRequest, obs Observer) (*StartSessionResult, error) {
	obs = SafeObserver(obs)
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	cctx, cancel := context.WithTimeout(e.clientCtx(ctx), timeout)
	defer cancel()
	if req.Host.IsSessionMachine() {
		unlock, err := e.store.LockHostShared(cctx, req.Host.Name)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}

	conn := req.Conn
	owned := false
	if conn == nil {
		var err error
		conn, err = e.dialSession(cctx, req.Host, req.DialInteractive)
		if err != nil {
			return nil, err
		}
		owned = true
	}
	if owned {
		defer conn.Close()
	}

	var settings client.Settings
	if req.Settings != nil {
		settings = *req.Settings
	} else {
		var warn string
		settings, warn = e.LoadSettingsChecked()
		if warn != "" {
			obs.Step(Step{
				ID:      "config.warning",
				State:   StepWarn,
				Message: warn,
				Detail:  map[string]any{"warning_code": "bad_config"},
			})
		}
	}
	args := ApplyTerminalArgs(req.Args, req.Terminal, settings)
	if err := ApplyUnwalledDowngrade(cctx, conn, req.Host, &args, req.ProbeWall); err != nil {
		obs.Step(Step{
			ID:      "session.wall_probe_warning",
			State:   StepWarn,
			Message: fmt.Sprintf("could not probe wall floor on %s (%v); recording downgrade floor as unknown", req.Host.Name, err),
			Detail:  map[string]any{"warning_code": "wall_probe_failed"},
		})
	}
	s, err := conn.NewSession(cctx, args)
	if err != nil {
		return nil, EnrichStartFailedError(req.Host.Name, err)
	}
	if s != nil && (req.ValidateSessionID || clientConnOf(conn) != nil) && !api.ValidSessionID(s.ID) {
		return nil, &client.UserError{
			Msg:  fmt.Sprintf("%s answered with a session ID that is not one: %+q", req.Host.Name, client.CleanLine(s.ID)),
			Hint: brand.Name + " host add " + safeHostHintArg(req.Host.Name) + " (reinstalls the helper)",
			Code: "protocol",
		}
	}
	if s != nil {
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookStart,
			Host:    req.Host.Name,
			Session: client.HookSession(*s),
		})
	}
	return &StartSessionResult{
		Host:         req.Host,
		Session:      s,
		ResolvedArgs: args,
	}, nil
}

// AgentInstallRequest configures `agents install` through the engine.
type AgentInstallRequest struct {
	Host            client.Host
	Conn            SessionConn
	DialInteractive bool
	Agent           agents.Agent
	Reinstall       bool
	Terminal        Terminal
}

// AgentInstallResult reports whether the agent was already installed or a new
// installer session was started.
type AgentInstallResult struct {
	Host             client.Host
	AlreadyInstalled bool
	Check            api.AgentCheck
	Session          *client.Session
}

// StartAgentInstall checks whether req.Agent is already installed on req.Host
// (returning AlreadyInstalled unless req.Reinstall is set) and otherwise
// starts its official installer in an unwalled session.
func (e *Engine) StartAgentInstall(ctx context.Context, req AgentInstallRequest, obs Observer) (*AgentInstallResult, error) {
	obs = SafeObserver(obs)
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	conn := req.Conn
	owned := false
	if conn == nil {
		var err error
		conn, err = e.dialSession(cctx, req.Host, req.DialInteractive)
		if err != nil {
			return nil, err
		}
		owned = true
	}
	if owned {
		defer conn.Close()
	}

	checker, ok := connCap[agentChecker](conn)
	if !ok {
		return nil, &Error{
			Code:    "protocol",
			Kind:    client.KindFailed,
			Message: "connection does not support agent checks",
			Try:     Try{Text: "Run again against a host helper connection."},
		}
	}
	checks, err := checker.AgentChecks(cctx)
	if err != nil {
		return nil, err
	}
	if c, found := findAgentCheck(checks, req.Agent.Kind); found && c.Installed && !req.Reinstall {
		return &AgentInstallResult{
			Host:             req.Host,
			AlreadyInstalled: true,
			Check:            c,
		}, nil
	}
	obs.Step(Step{
		ID:      "agent.install.starting",
		State:   StepRunning,
		Message: fmt.Sprintf("Installing %s on %s", req.Agent.Title, req.Host.Name),
	})
	started, err := e.StartUnwalledSession(cctx, UnwalledSessionRequest{
		Host:              req.Host,
		Conn:              conn,
		Args:              onboard.InstallArgs(req.Agent),
		Terminal:          req.Terminal,
		Timeout:           90 * time.Second,
		ValidateSessionID: true,
	}, obs)
	if err != nil {
		return nil, err
	}
	return &AgentInstallResult{
		Host:    req.Host,
		Session: started.Session,
	}, nil
}

// AgentLoginRequest configures `agents login` session lookup or startup.
type AgentLoginRequest struct {
	Host            client.Host
	Conn            SessionConn
	DialInteractive bool
	Agent           agents.Agent
	Terminal        Terminal
}

// AgentLoginResult holds the existing or newly started login session.
type AgentLoginResult struct {
	Host    client.Host
	Session client.Session
	Reused  bool
}

// StartAgentLogin verifies that req.Agent is installed and on PATH, reuses an
// already-running login session if one exists, or starts a new unwalled login
// session.
func (e *Engine) StartAgentLogin(ctx context.Context, req AgentLoginRequest, obs Observer) (*AgentLoginResult, error) {
	obs = SafeObserver(obs)
	args, err := CheckAgentLogin(req.Agent, req.Host.Name)
	if err != nil {
		return nil, err
	}
	conn := req.Conn
	owned := false
	if conn == nil {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		var err error
		conn, err = e.dialSession(cctx, req.Host, req.DialInteractive)
		if err != nil {
			return nil, err
		}
		owned = true
		ctx = cctx
	}
	if owned {
		defer conn.Close()
	}

	checker, ok := connCap[agentChecker](conn)
	if !ok {
		return nil, &Error{
			Code:    "protocol",
			Kind:    client.KindFailed,
			Message: "connection does not support agent checks",
			Try:     Try{Text: "Run again against a host helper connection."},
		}
	}
	checks, err := checker.AgentChecks(ctx)
	if err != nil {
		return nil, err
	}
	if err := checkAgentLoginReady(req.Host, req.Agent, checks); err != nil {
		return nil, err
	}
	lister, ok := connCap[sessionLister](conn)
	if !ok {
		return nil, &Error{
			Code:    "protocol",
			Kind:    client.KindFailed,
			Message: "connection does not support listing sessions",
			Try:     Try{Text: "Run again against a host helper connection."},
		}
	}
	list, err := lister.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	s, running := FindRunningLoginSession(list, args.Name)
	if !running {
		started, err := e.StartUnwalledSession(ctx, UnwalledSessionRequest{
			Host:              req.Host,
			Conn:              conn,
			Args:              args,
			Terminal:          req.Terminal,
			Timeout:           90 * time.Second,
			ValidateSessionID: true,
		}, obs)
		if err != nil {
			return nil, err
		}
		s = *started.Session
	}
	if !api.ValidSessionID(s.ID) {
		return nil, &client.UserError{
			Msg:  fmt.Sprintf("%s answered with a session ID that is not one: %+q", req.Host.Name, client.CleanLine(s.ID)),
			Hint: brand.Name + " host add " + safeHostHintArg(req.Host.Name) + " (reinstalls the helper)",
			Code: "protocol",
		}
	}
	return &AgentLoginResult{
		Host:    req.Host,
		Session: s,
		Reused:  running,
	}, nil
}

// CheckAgentLogin returns the login session arguments for a, or a usage error
// explaining how a authenticates when it has no login command of its own.
// hostName is the host named by the caller (empty when none was supplied).
func CheckAgentLogin(a agents.Agent, hostName string) (client.NewArgs, error) {
	if args, ok := onboard.LoginArgs(a); ok {
		return args, nil
	}
	return client.NewArgs{}, noLoginError(a, hostName)
}

func noLoginError(a agents.Agent, hostName string) error {
	if a.Setup != nil && len(a.Setup.LoginEnv) > 0 {
		return &Error{
			Code:    "no_login",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("%s has no login of its own. It reads %s", a.Kind, formatOrList(a.Setup.LoginEnv)),
			Try:     Try{Text: "Add the key under [secrets] in config.toml, and pass it with --secret."},
		}
	}
	try := Try{Action: "run", Args: []string{"--host", "<host>", a.Kind}}
	switch {
	case client.ValidHostName(hostName):
		try = Try{Action: "run", Args: []string{"--host", client.ShellQuote(hostName), a.Kind}}
	case hostName != "":
		try = Try{Action: "host ls"}
	}
	return &Error{
		Code:    "no_login",
		Kind:    client.KindUsage,
		Message: a.Kind + " has no login of its own, and needs none",
		Try:     try,
	}
}

func formatOrList(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	case 2:
		return xs[0] + " or " + xs[1]
	default:
		return strings.Join(xs[:len(xs)-1], ", ") + " or " + xs[len(xs)-1]
	}
}

func checkAgentLoginReady(h client.Host, a agents.Agent, checks []api.AgentCheck) error {
	c, ok := findAgentCheck(checks, a.Kind)
	switch {
	case !ok || !c.Installed:
		return &client.UserError{
			Msg:  fmt.Sprintf("%s is not installed on %s", a.Title, h.Name),
			Hint: onboard.InstallCommand(h.Name, a.Kind),
			Code: "agent_missing",
		}
	case !c.OnPath:
		c.Kind, c.Title = a.Kind, a.Title
		c.Path, c.LoginHow = client.CleanPath(c.Path), client.CleanLine(c.LoginHow)
		return &client.UserError{
			Msg:  fmt.Sprintf("%s is on %s, at %s, but a login shell does not find it", a.Title, h.Name, c.Path),
			Hint: onboard.Describe(h.Name, c).Try,
			Code: "agent_not_on_path",
		}
	}
	return nil
}

func findAgentCheck(checks []api.AgentCheck, kind string) (api.AgentCheck, bool) {
	for _, c := range checks {
		if c.Kind == kind {
			return c, true
		}
	}
	return api.AgentCheck{}, false
}

// FindRunningLoginSession returns the newest non-ended session named name in list.
func FindRunningLoginSession(list []client.Session, name string) (client.Session, bool) {
	var found client.Session
	ok := false
	for _, s := range list {
		if s.Name == name && !client.Ended(s) && (!ok || !s.CreatedAt.Before(found.CreatedAt)) {
			found, ok = s, true
		}
	}
	return found, ok
}
