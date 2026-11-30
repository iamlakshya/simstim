package engine

import (
	"context"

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
func (e *Engine) OpenShellSession(ctx context.Context, req OpenShellRequest, _ Observer) (*OpenShellResult, error) {
	if req.Name != "" {
		if err := client.CheckSessionName(req.Name); err != nil {
			return nil, err
		}
	}
	var settings client.Settings
	if req.Settings != nil {
		settings = *req.Settings
	} else {
		settings = e.store.LoadSettings()
	}
	if !api.IsWalled(req.Target.Wall) {
		args := client.UnwalledShellArgs(req.Host, req.Target, client.ShellOptions{
			Name:     req.Name,
			Cols:     req.Terminal.Cols,
			Rows:     req.Terminal.Rows,
			Settings: settings,
		})
		args.Term = req.Terminal.Term
		args.ColorTerm = req.Terminal.ColorTerm
		args.TermProgram = req.Terminal.TermProgram
		args.TermProgramVersion = req.Terminal.TermProgramVersion
		args = ApplyTerminalArgs(args, req.Terminal, settings)
		s, err := req.Conn.NewSession(ctx, args)
		if err != nil {
			return nil, EnrichStartFailedError(req.Host.Name, err)
		}
		if !req.SkipRemember && s != nil {
			e.store.RememberSession(req.Host.Name, *s)
		}
		if s != nil {
			e.EmitLaptopEvent(ctx, settings, client.HookInput{
				Event:   client.LaptopHookStart,
				Host:    req.Host.Name,
				Session: client.HookSession(*s),
			})
		}
		return &OpenShellResult{Session: s, Created: true}, nil
	}
	if !req.New {
		if lister, ok := req.Conn.(sessionLister); ok {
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
	if cc := clientConnOf(req.Conn); cc != nil && !cc.HasFeature("spawn") {
		return nil, &client.UserError{
			Msg:  "the helper on " + req.Host.Name + " is too old for shells and commands in a sandbox",
			Hint: brand.Name + " host add " + req.Host.Name + " (updates the helper)",
			Code: "wall_helper_old",
		}
	}
	args := ApplyTerminalArgs(client.NewArgs{
		In:    req.Target.ID,
		Agent: "shell",
		Name:  req.Name,
		Shell: settings.Sandbox.Shell,
	}, req.Terminal, settings)
	s, err := req.Conn.NewSession(ctx, args)
	if err != nil {
		return nil, EnrichStartFailedError(req.Host.Name, err)
	}
	if !req.SkipRemember && s != nil {
		e.store.RememberSession(req.Host.Name, *s)
	}
	if s != nil {
		e.EmitLaptopEvent(ctx, settings, client.HookInput{
			Event:   client.LaptopHookStart,
			Host:    req.Host.Name,
			Session: client.HookSession(*s),
		})
	}
	return &OpenShellResult{Session: s, Created: true}, nil
}
