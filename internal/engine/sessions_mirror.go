package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// MirrorStartOptions configures session-start behaviour for PrepareLocalMirror.
type MirrorStartOptions struct {
	Interactive     bool
	RuntimeManifest func() api.RuntimeManifest
	RememberSetup   func(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error)
	RememberGrants  func(ctx context.Context, host, repo, hash string, ans map[string]bool) (*client.UserError, error)
}

// SupportsMirrorWall reports whether wall level supports laptop folder
// mirroring.
func SupportsMirrorWall(level string) bool {
	switch level {
	case api.LevelProcess, api.LevelGVisor, api.LevelMicroVM:
		return true
	default:
		return false
	}
}

// PrepareLocalMirror applies host and config sandbox defaults and, for walled
// sessions, mirrors the laptop folder, absolute paths, non-secret agent
// settings and git identity into the sandbox (decision 0061). All progress and
// prompts flow through obs and respect ctx / startCtx without CLI coupling.
func (e *Engine) PrepareLocalMirror(
	ctx context.Context,
	obs Observer,
	h client.Host,
	settings client.Settings,
	agent agents.Agent,
	laptopDir string,
	opts MirrorStartOptions,
) (*MirrorPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	obs = SafeObserver(obs)
	prep, err := e.PrepareStartResources(ctx, h, settings, StartResourceOptions{Dir: "~"}, obs)
	if err != nil {
		return nil, err
	}
	startReq := StartSessionRequest{
		Interactive:     opts.Interactive,
		RuntimeManifest: opts.RuntimeManifest,
		RememberSetup:   opts.RememberSetup,
		RememberGrants:  opts.RememberGrants,
	}
	return &MirrorPlan{
		Cwd:       "~",
		Resources: prep,
		StartSession: func(startCtx context.Context, conn *client.Conn, host client.Host, a client.NewArgs) (*client.Session, error) {
			return e.startLocalMirrorSession(startCtx, obs, conn, host, settings, agent, laptopDir, a, prep, opts, startReq)
		},
	}, nil
}

func (e *Engine) startLocalMirrorSession(
	startCtx context.Context,
	obs Observer,
	conn *client.Conn,
	host client.Host,
	settings client.Settings,
	agent agents.Agent,
	laptopDir string,
	a client.NewArgs,
	prep *StartSessionResources,
	opts MirrorStartOptions,
	startReq StartSessionRequest,
) (*client.Session, error) {
	if err := startCtx.Err(); err != nil {
		return nil, err
	}
	if host.IsSessionMachine() && !startReq.HostLockHeld {
		unlock, err := e.store.LockHostShared(e.clientCtx(startCtx), host.Name)
		if err != nil {
			return nil, err
		}
		defer unlock()
		startReq.HostLockHeld = true
	}
	if a.Continue && !SupportsMirrorWall(a.Wall) {
		return nil, &client.UserError{
			Msg:  "--continue needs a walled session so paths match your laptop",
			Hint: fmt.Sprintf("Run without --wall %s, such as %s run --continue %s.", a.Wall, brand.Name, agent.Kind),
			Code: "continue_wall",
			Kind: client.KindRefused,
		}
	}
	if !SupportsMirrorWall(a.Wall) {
		return sessionFromStartResult(e.StartWithResources(startCtx, conn, host, a, prep, startReq, obs))
	}
	prep.ApplySizing(&a)
	scanSecrets := apiSecretsToStrings(a.Secrets)
	defer clear(scanSecrets)
	pm, err := client.PrepareMirrorFolderWithOptions(startCtx, laptopDir, agent.Kind, settings, host, client.MirrorOptions{
		Continue: a.Continue,
		Secrets:  scanSecrets,
	}, func(ev client.SeedProgress) {
		emitMirrorSeedProgress(obs, ev)
	})
	if err != nil {
		return nil, err
	}
	defer pm.Cleanup()
	if pm.Conversations != nil {
		if err := confirmAndNoteCarriedConversation(startCtx, obs, host.Name, pm.Conversations); err != nil {
			return nil, err
		}
	}
	if prep != nil && len(prep.CopyItems) > 0 {
		pm.CopyItems = prep.CopyItems
		pm.CopyInMax = prep.CopyMax
	}
	var createdArgs client.NewArgs
	started, err := client.StartMirroredSessionWith(startCtx, conn, host, a, pm, func(callCtx context.Context, args client.NewArgs) (*client.Session, error) {
		args.HostName = host.Name
		createdArgs = args
		return sessionFromStartResult(e.CreateSession(callCtx, CreateSessionRequest{
			Host:            host,
			Conn:            conn,
			Args:            args,
			Interactive:     opts.Interactive,
			HostLockHeld:    startReq.HostLockHeld,
			RuntimeManifest: opts.RuntimeManifest,
			RememberSetup:   opts.RememberSetup,
			RememberGrants:  opts.RememberGrants,
		}, obs))
	})
	if err != nil {
		return started, err
	}
	if started != nil && prep != nil && len(prep.CopyItems) > 0 {
		e.rememberSessionCopyIn(obs, host.Name, started.ID, client.CopyInRecord{
			Specs:   prep.CLICopySpecs,
			Repo:    createdArgs.Repo,
			Profile: createdArgs.Profile,
		})
	}
	return started, nil
}

func sessionFromStartResult(res *StartSessionResult, err error) (*client.Session, error) {
	if err != nil {
		if res != nil {
			return res.Session, err
		}
		return nil, err
	}
	return res.Session, nil
}

func emitMirrorSeedProgress(obs Observer, ev client.SeedProgress) {
	switch ev.Kind {
	case client.SeedProgressUntracked:
		if len(ev.Files) > 0 {
			obs.Step(Step{
				ID:      "mirror.seed_untracked",
				State:   StepRunning,
				Message: fmt.Sprintf("Sending %d untracked file(s) from %s.", len(ev.Files), ev.Repo),
				Detail:  map[string]any{"raw_line": true},
			})
		}
	case client.SeedProgressLeftOnLaptop:
		if len(ev.Files) > 0 {
			obs.Step(Step{
				ID:      "mirror.seed_left_on_laptop",
				State:   StepRunning,
				Message: "Left on this laptop: " + strings.Join(ev.Files, ", "),
				Detail:  map[string]any{"raw_line": true},
			})
		}
	}
}

// ConfirmCarriedConversation runs the user-facing confirmation when transcript
// scanning finds potential pasted secrets and emits the carry/skip notices
// through obs.
func ConfirmCarriedConversation(ctx context.Context, obs Observer, hostName string, conv *client.PreparedConversation) error {
	return confirmAndNoteCarriedConversation(ctx, obs, hostName, conv)
}

func confirmAndNoteCarriedConversation(ctx context.Context, obs Observer, hostName string, conv *client.PreparedConversation) error {
	if conv == nil || len(conv.Files) == 0 {
		return nil
	}
	shortHost := api.CleanText(hostName, 80)
	if len(conv.Findings) > 0 {
		summary := client.CleanLine(conv.FindingSummary())
		ans, err := obs.Ask(ctx, Question{
			Prompt: MustPrompt(PromptIDCarryConversation),
			Text:   fmt.Sprintf("Copy this conversation to %s anyway?", shortHost),
			Need:   "confirmation to carry conversation files that may hold secrets",
			Detail: map[string]any{
				"host":       shortHost,
				"agent_kind": conv.AgentKind,
				"summary":    summary,
			},
		})
		if err != nil {
			return err
		}
		if ans.UsedDefault {
			return &client.UserError{
				Msg:  "local conversation files may hold pasted secrets: " + summary,
				Hint: fmt.Sprintf("Remove the secrets from those transcripts, or start a fresh session with %s run %s.", brand.Name, conv.AgentKind),
				Code: "copy_sensitive",
				Kind: client.KindRefused,
			}
		}
		if !ans.Confirmed {
			return &client.UserError{
				Msg:  "did not copy local conversation with possible secrets",
				Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, conv.AgentKind),
				Code: "copy_sensitive",
				Kind: client.KindRefused,
			}
		}
	}
	unit := "files"
	if len(conv.Files) == 1 {
		unit = "file"
	}
	obs.Step(Step{
		ID:    "mirror.conversation_carry",
		State: StepRunning,
		Message: fmt.Sprintf("Carrying local %s conversation (%d %s, %s) to %s. Transcripts stay on the host as session data; any secrets pasted into them travel too.",
			conv.AgentKind, len(conv.Files), unit, formatMirrorBytes(conv.TotalBytes), shortHost),
		Detail: map[string]any{"say": true},
	})
	for _, sk := range conv.Skipped {
		obs.Step(Step{
			ID:      "mirror.conversation_skip",
			State:   StepRunning,
			Message: fmt.Sprintf("Skipped %s.", client.CleanLine(sk)),
			Detail:  map[string]any{"say": true},
		})
	}
	return nil
}

func formatMirrorBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

func apiSecretsToStrings(in map[string]api.Secret) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if k != "" && v != "" {
			out[k] = string(v)
		}
	}
	return out
}
