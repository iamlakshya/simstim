package engine

import (
	"context"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// OpenShellRequest configures opening or reusing an interactive shell inside a
// target session's sandbox (or a host shell beside an unwalled session).
type OpenShellRequest struct {
	Host         client.Host
	Conn         SessionConn
	Target       client.Session
	New          bool
	Name         string
	Settings     *client.Settings
	Terminal     Terminal
	SkipRemember bool
}

// OpenShellResult returns the shell session and whether a new one was started.
type OpenShellResult struct {
	Session *client.Session
	Created bool
}

// OpenShellSession implements the shared `shell` / launcher `session: shell`
// use case across any SessionConn (real *client.Conn or fake test connection).
func (e *Engine) OpenShellSession(ctx context.Context, req OpenShellRequest, obs Observer) (*OpenShellResult, error) {
	obs = SafeObserver(obs)
	if req.Name != "" {
		if err := client.CheckSessionName(req.Name); err != nil {
			return nil, err
		}
	}
	unlock, err := e.lockSessionMachineShared(ctx, req.Host, false)
	if err != nil {
		return nil, err
	}
	defer unlock()
	settings := e.loadShellSettings(req.Settings, obs)
	if !api.UsesSupervisor(req.Target.Wall) {
		return e.openUnwalledShell(ctx, req, settings)
	}
	if !req.New {
		if lister, ok := connCap[sessionLister](req.Conn); ok {
			list, err := lister.Sessions(ctx)
			if err != nil {
				return nil, err
			}
			if existing, ok := client.FindShellSession(list, req.Target); ok {
				if !req.SkipRemember {
					e.store.RememberSession(req.Host.Name, existing)
				}
				return &OpenShellResult{Session: &existing, Created: false}, nil
			}
		}
	}
	if fc, ok := connCap[featureChecker](req.Conn); ok && !fc.HasFeature("spawn") {
		if !api.IsWalled(req.Target.Wall) {
			return e.openUnwalledShell(ctx, req, settings)
		}
		return nil, &client.UserError{
			Msg:  "the helper on " + req.Host.Name + " is too old for shells and commands in a sandbox",
			Hint: brand.Name + " host add " + safeHostHintArg(req.Host.Name) + " (updates the helper)",
			Code: "wall_helper_old",
		}
	}
	args := ApplyTerminalArgs(client.NewArgs{
		In:    req.Target.ID,
		Agent: "shell",
		Name:  req.Name,
		Shell: settings.Sandbox.Shell,
	}, req.Terminal, settings)
	s, err := req.Conn.NewSession(e.clientCtx(ctx), args)
	if err != nil && !api.IsWalled(req.Target.Wall) {
		var ue *client.UserError
		if errors.As(err, &ue) && ue.Code == "not_walled" {
			return e.openUnwalledShell(ctx, req, settings)
		}
	}
	if err != nil {
		return nil, EnrichStartFailedError(req.Host.Name, err)
	}
	return e.finishNewShellSession(ctx, req, settings, s), nil
}

func (e *Engine) openUnwalledShell(ctx context.Context, req OpenShellRequest, settings client.Settings) (*OpenShellResult, error) {
	args, err := client.UnwalledShellArgs(req.Host, req.Target, client.ShellOptions{
		Name:     req.Name,
		Cols:     req.Terminal.Cols,
		Rows:     req.Terminal.Rows,
		Settings: settings,
	})
	if err != nil {
		return nil, err
	}
	args.Term = req.Terminal.Term
	args.ColorTerm = req.Terminal.ColorTerm
	args.TermProgram = req.Terminal.TermProgram
	args.TermProgramVersion = req.Terminal.TermProgramVersion
	args = ApplyTerminalArgs(args, req.Terminal, settings)
	s, err := req.Conn.NewSession(e.clientCtx(ctx), args)
	if err != nil {
		return nil, EnrichStartFailedError(req.Host.Name, err)
	}
	return e.finishNewShellSession(ctx, req, settings, s), nil
}

func (e *Engine) finishNewShellSession(ctx context.Context, req OpenShellRequest, settings client.Settings, s *client.Session) *OpenShellResult {
	if s != nil {
		if !req.SkipRemember {
			e.store.RememberSession(req.Host.Name, *s)
		}
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookStart,
			Host:    req.Host.Name,
			Session: client.HookSession(*s),
		})
	}
	return &OpenShellResult{Session: s, Created: true}
}

func (e *Engine) loadShellSettings(provided *client.Settings, obs Observer) client.Settings {
	if provided != nil {
		return *provided
	}
	settings, warn := e.LoadSettingsChecked()
	if warn != "" {
		obs.Step(Step{
			ID:      "config.warning",
			State:   StepWarn,
			Message: warn,
			Detail:  map[string]any{"warning_code": "bad_config"},
		})
	}
	return settings
}
