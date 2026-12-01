package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// sessionsStartArgs intentionally omits wall-widening, policy-widening and
// trust-widening controls (downgrade, allow, preset, profile, secrets,
// ssh_keys, expose and setup_script). Unknown fields are rejected by the
// tool's input JSON Schema.
type sessionsStartArgs struct {
	Host         string   `json:"host,omitempty" jsonschema:"Saved host name. Omit to use the default host."`
	Agent        string   `json:"agent,omitempty" jsonschema:"Agent kind (for example claude, codex, opencode or shell). Defaults to shell."`
	AgentArgs    []string `json:"agent_args,omitempty" jsonschema:"Extra arguments passed to the agent command."`
	Argv         []string `json:"argv,omitempty" jsonschema:"Explicit command argv to run instead of the default agent command."`
	Dir          string   `json:"dir,omitempty" jsonschema:"Working directory on the host."`
	Mkdir        bool     `json:"mkdir,omitempty" jsonschema:"Create the working directory if missing."`
	Name         string   `json:"name,omitempty" jsonschema:"Optional session name."`
	Worktree     bool     `json:"worktree,omitempty" jsonschema:"Start the session in its own git worktree and branch."`
	Base         string   `json:"base,omitempty" jsonschema:"Base git branch when worktree is true."`
	Inline       bool     `json:"inline,omitempty" jsonschema:"Start the agent in inline mode when supported."`
	Task         string   `json:"task,omitempty" jsonschema:"Optional task prompt passed to the agent."`
	RemoveOnExit bool     `json:"remove_on_exit,omitempty" jsonschema:"Delete the session automatically when its process exits."`
	Wall         string   `json:"wall,omitempty" jsonschema:"Sandbox wall level (process, gvisor or microvm). Omit to use the host default; none and plain are refused."`
	Deny         []string `json:"deny,omitempty" jsonschema:"Additional outbound network deny rules (narrowing only)."`
	Image        string   `json:"image,omitempty" jsonschema:"Pinned microvm image reference."`
	CPUs         int      `json:"cpus,omitempty" jsonschema:"CPU limit for the sandbox."`
	Memory       string   `json:"memory,omitempty" jsonschema:"Memory limit such as 512M or 2G."`
	Cols         int      `json:"cols,omitempty" jsonschema:"Initial terminal columns."`
	Rows         int      `json:"rows,omitempty" jsonschema:"Initial terminal rows."`
	Confirm      bool     `json:"confirm,omitempty" jsonschema:"Explicit confirmation required: set to true after confirming with the user before starting a session."`
}

type sessionsSendArgs struct {
	Session string `json:"session" jsonschema:"Session address (<host>/<id>, unique session name, or - for the last attached session)."`
	Text    string `json:"text" jsonschema:"Text to type into the running session."`
	NoEnter bool   `json:"no_enter,omitempty" jsonschema:"Send text without a trailing Enter key."`
	Wait    string `json:"wait,omitempty" jsonschema:"Optional target state to wait for after sending: idle, needs_input, ended or running."`
	Timeout string `json:"timeout,omitempty" jsonschema:"Optional Go duration timeout when wait is set (for example 30s)."`
	Confirm string `json:"confirm,omitempty" jsonschema:"Explicit confirmation required: set to the exact session address after confirming with the user."`
}

type sessionsStopArgs struct {
	Session string `json:"session" jsonschema:"Session address (<host>/<id>, unique session name, or - for the last attached session)."`
	Confirm string `json:"confirm,omitempty" jsonschema:"Explicit confirmation required: set to the exact session address after confirming with the user."`
}

func (s *Server) registerWriteTools() {
	s.registerSessionsStart()
	s.registerSessionsSend()
	s.registerSessionsStop()
}

func (s *Server) registerSessionsStart() {
	addTypedTool(s,
		ToolMeta{Name: "sessions_start", RequiresConfirm: true, OutputSchemaName: "session"},
		&sdkmcp.Tool{
			Name:  "sessions_start",
			Title: "Start detached walled session",
			Description: "Start a detached sandboxed session on a saved host. Requires confirm: true after confirming with the user. " +
				"Cannot disable or downgrade walls, widen network policy, bind secrets or SSH keys, or run repository setup scripts.",
			Annotations: &sdkmcp.ToolAnnotations{
				Title:           "Start detached walled session",
				ReadOnlyHint:    false,
				DestructiveHint: ptrBool(false),
				IdempotentHint:  false,
				OpenWorldHint:   ptrBool(false),
			},
		},
		s.handleSessionsStart,
	)
}

func (s *Server) handleSessionsStart(ctx context.Context, req *sdkmcp.CallToolRequest, in sessionsStartArgs) (schema.Session, error) {
	if in.CPUs < 0 || in.Cols < 0 || in.Rows < 0 {
		return schema.Session{}, invalidArgError(
			"cpus, cols and rows must be zero or positive",
			"Omit cpus, cols and rows for defaults or pass positive integers.",
		)
	}
	wall := strings.TrimSpace(in.Wall)
	switch strings.ToLower(wall) {
	case "none", "plain":
		return schema.Session{}, refusedError(
			"wall_widening_refused",
			"MCP sessions_start cannot disable the sandbox wall (wall \"none\" is refused)",
			"Omit wall to use the host default, or pass \"process\", \"gvisor\" or \"microvm\".",
		)
	}
	var memBytes int64
	var memSet bool
	if m := strings.TrimSpace(in.Memory); m != "" {
		n, perr := api.ParseSize(m)
		if perr != nil || n <= 0 {
			return schema.Session{}, invalidArgError(
				fmt.Sprintf("invalid memory %q (expected a size such as 2G or 512M)", in.Memory),
				"Pass a positive memory size with a unit such as 512M or 2G.",
			)
		}
		memBytes = n
		memSet = true
	}

	resolved, err := s.engine.Store().ResolveHost(client.ResolveHostOptions{Arg: in.Host})
	if err != nil {
		return schema.Session{}, err
	}
	if resolved.Auto {
		return schema.Session{}, &engine.Error{
			Code:    "unsupported",
			Kind:    client.KindUsage,
			Message: "sessions_start does not support host \"auto\" yet",
			Try:     engine.Try{Text: "Pass a saved host name in host, or omit host to use the default host."},
		}
	}

	if !in.Confirm {
		return schema.Session{}, confirmRequiredError(
			"sessions_start",
			"explicit confirmation (confirm: true) before starting a session on "+resolved.Host.Name,
			resolved.Host.Name,
			"Confirm with the user, then retry sessions_start with confirm: true.",
			engine.AnswerBool,
		)
	}

	agentKind := strings.TrimSpace(in.Agent)
	agentExplicit := agentKind != ""
	if agentKind == "" {
		agentKind = "shell"
	}

	obs := newMCPObserver(req)
	obs.notify(ctx, engine.Step{
		ID:      "session.start",
		State:   engine.StepRunning,
		Message: "starting session on " + resolved.Host.Name,
	})
	res, err := s.engine.StartSession(ctx, engine.StartSessionRequest{
		Host:             resolved.Host,
		DialInteractive:  false,
		Interactive:      false,
		Downgrade:        false,
		RemoveWaitAttach: false,
		Agent:            agentKind,
		AgentExplicit:    agentExplicit,
		AgentArgs:        in.AgentArgs,
		Argv:             in.Argv,
		Dir:              in.Dir,
		DirExplicit:      strings.TrimSpace(in.Dir) != "",
		MakeFolder:       in.Mkdir,
		Name:             in.Name,
		Worktree:         in.Worktree,
		Base:             in.Base,
		Inline:           in.Inline,
		Task:             in.Task,
		RemoveOnExit:     in.RemoveOnExit,
		Wall:             wall,
		Deny:             in.Deny,
		Image:            in.Image,
		CPUs:             in.CPUs,
		CPUsSet:          in.CPUs > 0,
		Memory:           memBytes,
		MemorySet:        memSet,
		Setup:            "skip",
		Terminal: engine.Terminal{
			Cols: in.Cols,
			Rows: in.Rows,
		},
	}, obs.observer(ctx))
	if err != nil {
		return schema.Session{}, err
	}
	obs.notify(ctx, engine.Step{
		ID:      "session.start",
		State:   engine.StepDone,
		Message: "started " + res.Host.Name + "/" + res.Session.ID,
	})
	return engine.MapSession(res.Host.Name, *res.Session), nil
}

func (s *Server) registerSessionsSend() {
	addTypedTool(s,
		ToolMeta{Name: "sessions_send", RequiresConfirm: true, OutputSchemaName: "session"},
		&sdkmcp.Tool{
			Name:  "sessions_send",
			Title: "Send text to session",
			Description: "Type text into a running session without attaching, optionally waiting for a state. " +
				"Requires confirm set to the exact session address after confirming with the user.",
			Annotations: &sdkmcp.ToolAnnotations{
				Title:           "Send text to session",
				ReadOnlyHint:    false,
				DestructiveHint: ptrBool(false),
				IdempotentHint:  false,
				OpenWorldHint:   ptrBool(false),
			},
		},
		func(ctx context.Context, _ *sdkmcp.CallToolRequest, in sessionsSendArgs) (schema.Session, error) {
			addr := strings.TrimSpace(in.Session)
			if addr == "" {
				return schema.Session{}, invalidArgError(
					"session is required",
					"Pass a session address such as <host>/<id> or a unique session name.",
				)
			}
			var timeout time.Duration
			var timeoutSet bool
			if t := strings.TrimSpace(in.Timeout); t != "" {
				d, perr := time.ParseDuration(t)
				if perr != nil {
					return schema.Session{}, invalidArgError(
						fmt.Sprintf("invalid timeout %q: %v", in.Timeout, perr),
						"Pass a Go duration such as 30s or 2m.",
					)
				}
				timeout = d
				timeoutSet = true
			}
			if strings.TrimSpace(in.Confirm) != addr {
				return schema.Session{}, confirmRequiredError(
					"sessions_send",
					fmt.Sprintf("explicit confirmation matching %q before sending text", addr),
					addr,
					fmt.Sprintf("Confirm with the user, then retry sessions_send with confirm set to %q.", addr),
					engine.AnswerString,
				)
			}

			res, err := s.engine.SendSession(ctx, engine.SendSessionRequest{
				Session:    addr,
				Text:       in.Text,
				NoEnter:    in.NoEnter,
				Wait:       in.Wait,
				Timeout:    timeout,
				TimeoutSet: timeoutSet,
			})
			if err != nil {
				return schema.Session{}, err
			}
			return res.ToSchema(), nil
		},
	)
}

func (s *Server) registerSessionsStop() {
	addTypedTool(s,
		ToolMeta{Name: "sessions_stop", RequiresConfirm: true, OutputSchemaName: "session"},
		&sdkmcp.Tool{
			Name:  "sessions_stop",
			Title: "Stop session",
			Description: "Stop a running session while keeping its files, worktree and conversation for later resume. " +
				"Requires confirm set to the exact session address after confirming with the user.",
			Annotations: &sdkmcp.ToolAnnotations{
				Title:           "Stop session",
				ReadOnlyHint:    false,
				DestructiveHint: ptrBool(true),
				IdempotentHint:  true,
				OpenWorldHint:   ptrBool(false),
			},
		},
		func(ctx context.Context, _ *sdkmcp.CallToolRequest, in sessionsStopArgs) (schema.Session, error) {
			addr := strings.TrimSpace(in.Session)
			if addr == "" {
				return schema.Session{}, invalidArgError(
					"session is required",
					"Pass a session address such as <host>/<id> or a unique session name.",
				)
			}
			if strings.TrimSpace(in.Confirm) != addr {
				return schema.Session{}, confirmRequiredError(
					"sessions_stop",
					fmt.Sprintf("explicit confirmation matching %q before stopping the session", addr),
					addr,
					fmt.Sprintf("Confirm with the user, then retry sessions_stop with confirm set to %q.", addr),
					engine.AnswerString,
				)
			}

			res, err := s.engine.StopSession(ctx, engine.StopSessionRequest{Session: addr})
			if err != nil {
				return schema.Session{}, err
			}
			return res.ToSchema(), nil
		},
	)
}
