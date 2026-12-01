package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// terminalInfo snapshots the CLI's terminal dimensions, identity and secret-TTY
// capability once at the adapter boundary so internal/engine never reads
// term.GetSize or TERM environment variables (decision 0066).
func terminalInfo(cmd *cobra.Command) engine.Terminal {
	cols, rows := ioOf(cmd).Size()
	return engine.Terminal{
		Cols:               cols,
		Rows:               rows,
		Term:               os.Getenv("TERM"),
		ColorTerm:          os.Getenv("COLORTERM"),
		TermProgram:        os.Getenv("TERM_PROGRAM"),
		TermProgramVersion: os.Getenv("TERM_PROGRAM_VERSION"),
		SecretTTY:          secretTerminal(cmd),
	}
}

func terminalInfoCtx(ctx context.Context) engine.Terminal {
	cols, rows := ioFrom(ctx).Size()
	return engine.Terminal{
		Cols:               cols,
		Rows:               rows,
		Term:               os.Getenv("TERM"),
		ColorTerm:          os.Getenv("COLORTERM"),
		TermProgram:        os.Getenv("TERM_PROGRAM"),
		TermProgramVersion: os.Getenv("TERM_PROGRAM_VERSION"),
	}
}

func cliRememberSetup(ctx context.Context, host, repo string, run bool, hash string) (*client.UserError, error) {
	sctx, cancel := stopping(ctx)
	defer cancel()
	return client.RememberSetupContext(sctx, host, repo, run, hash)
}

func cliRememberGrants(ctx context.Context, host, repo, hash string, ans map[string]bool) (*client.UserError, error) {
	sctx, cancel := stopping(ctx)
	defer cancel()
	return client.RememberGrantsContext(sctx, host, repo, hash, ans)
}

// sessionObserver bridges engine progress steps and session-start questions
// onto the CLI's existing byte-exact stderr/JSON notes and terminal prompts.
func sessionObserver(cmd *cobra.Command) engine.Observer {
	p := prompts(cmd)
	return engine.FuncObserver{
		OnStep: func(s engine.Step) {
			if ev, ok := s.Detail["seed_progress"].(client.SeedProgress); ok {
				if !jsonOn(cmd) && ev.Kind == client.SeedProgressUntracked && len(ev.Files) > 0 {
					errOut := ioOf(cmd).ErrOut
					fmt.Fprintf(errOut, "Sending %d untracked file(s) from %s:\n", len(ev.Files), client.CleanLine(ev.Repo))
					for _, rel := range ev.Files {
						fmt.Fprintf(errOut, "  + %s\n", client.CleanLine(rel))
					}
				}
				return
			}
			if warningCode, ok := s.Detail["warning_code"].(string); ok {
				tryHint, _ := s.Detail["try"].(string)
				printWarning(stderrFor(cmd, jsonOn(cmd), warningCode), &client.UserError{Msg: s.Message, Hint: tryHint, Code: warningCode})
				return
			}
			if noteCode, ok := s.Detail["note_code"].(string); ok {
				note(cmd, noteCode, s.Message)
				return
			}
			if rawLine, ok := s.Detail["raw_line"].(bool); ok && rawLine {
				if sayOnly, _ := s.Detail["say"].(bool); sayOnly {
					say(cmd, "%s\n", s.Message)
					return
				}
				errPrintln(cmd, s.Message)
				return
			}
			if sayOnly, ok := s.Detail["say"].(bool); ok && sayOnly {
				say(cmd, "%s\n", s.Message)
				return
			}
		},
		OnAsk: func(ctx context.Context, q engine.Question) (engine.Answer, error) {
			return askSessionQuestion(ctx, cmd, p, q)
		},
	}
}

func askSessionQuestion(ctx context.Context, cmd *cobra.Command, p *prompter, q engine.Question) (engine.Answer, error) {
	switch q.Prompt.ID {
	case engine.PromptMakeFolder.ID:
		return askFolderSessionQuestion(ctx, p, q)
	case engine.PromptRepoGrants.ID:
		return askGrantSessionQuestion(ctx, p, q)
	case engine.PromptSetupScript.ID:
		return askSetupSessionQuestion(ctx, p, q)
	case engine.PromptTrustHost.ID:
		ok, err := secretPrompter(cmd).yesNo(ctx, q.Text, false)
		return engine.Answer{Confirmed: ok}, err
	case engine.PromptUpgradeRuntime.ID:
		return askRuntimeUpgradeQuestion(ctx, p, q)
	case engine.PromptCarryConversation.ID:
		return askCarryConversationQuestion(ctx, cmd, p, q)
	default:
		return p.observer().Ask(ctx, q)
	}
}

func askCarryConversationQuestion(ctx context.Context, cmd *cobra.Command, qp *prompter, q engine.Question) (engine.Answer, error) {
	if !qp.on {
		return engine.Answer{Confirmed: false, UsedDefault: true}, nil
	}
	agentKind, _ := q.Detail["agent_kind"].(string)
	summary, _ := q.Detail["summary"].(string)
	if agentKind != "" && summary != "" {
		fmt.Fprintf(ioOf(cmd).ErrOut, "Warning: local %s conversation files may hold pasted secrets: %s.\n", agentKind, summary)
	}
	ok, err := qp.yesNo(ctx, q.Text, false)
	if err != nil {
		return engine.Answer{}, err
	}
	if stopped(ctx) {
		return engine.Answer{}, errInterrupted
	}
	return engine.Answer{Confirmed: ok}, nil
}

func askFolderSessionQuestion(ctx context.Context, qp *prompter, q engine.Question) (engine.Answer, error) {
	host, _ := q.Detail["host"].(string)
	fq, _ := q.Detail["question"].(client.FolderQuestion)
	yes, err := askMakeFolder(ctx, qp, host, fq)
	if err != nil {
		return engine.Answer{}, err
	}
	if !yes {
		return engine.Answer{}, qp.cancel()
	}
	if stopped(ctx) {
		return engine.Answer{}, errInterrupted
	}
	return engine.Answer{Confirmed: true}, nil
}

func askGrantSessionQuestion(ctx context.Context, qp *prompter, q engine.Question) (engine.Answer, error) {
	if !qp.on {
		return engine.Answer{UsedDefault: true}, nil
	}
	host, _ := q.Detail["host"].(string)
	gq, _ := q.Detail["question"].(client.GrantQuestion)
	past, _ := q.Detail["past"].(client.GrantPast)
	ansMap, err := askGrants(ctx, qp, host, gq, past)
	if err != nil {
		return engine.Answer{}, err
	}
	if stopped(ctx) {
		return engine.Answer{}, errInterrupted
	}
	var approved []string
	for _, target := range gq.Allow {
		if ansMap[target] {
			approved = append(approved, target)
		}
	}
	return engine.Answer{Values: approved}, nil
}

func askSetupSessionQuestion(ctx context.Context, qp *prompter, q engine.Question) (engine.Answer, error) {
	if !qp.on {
		return engine.Answer{UsedDefault: true}, nil
	}
	host, _ := q.Detail["host"].(string)
	sq, _ := q.Detail["question"].(client.SetupQuestion)
	past, _ := q.Detail["past"].(client.SetupPast)
	run, err := askSetup(ctx, qp, host, sq, past)
	if err != nil {
		return engine.Answer{}, err
	}
	if stopped(ctx) {
		return engine.Answer{}, errInterrupted
	}
	return engine.Answer{Confirmed: run}, nil
}

func askRuntimeUpgradeQuestion(ctx context.Context, qp *prompter, q engine.Question) (engine.Answer, error) {
	if !qp.on {
		return engine.Answer{Confirmed: false, UsedDefault: true}, nil
	}
	ok, err := qp.yesNo(ctx, q.Text, false)
	if err != nil {
		return engine.Answer{}, err
	}
	if stopped(ctx) {
		return engine.Answer{}, errInterrupted
	}
	return engine.Answer{Confirmed: ok}, nil
}

// buildCLIStartRequest maps validated `new` flags onto an engine.StartSessionRequest.
func buildCLIStartRequest(
	cmd *cobra.Command,
	h client.Host,
	settings, rawSettings client.Settings,
	m parsedNewMode,
	o newOpts,
	autoCand *client.Candidate,
	autoNeed *api.Need,
) (engine.StartSessionRequest, error) {
	memFlag, hasMemFlag, err := parseMemoryPairFlags(cmd, o.resources.memory, o.resources.memoryMax)
	if err != nil {
		return engine.StartSessionRequest{}, err
	}
	cpusFlag, hasCPUsFlag, err := parseCPUsFlag(cmd, o.resources.cpus)
	if err != nil {
		return engine.StartSessionRequest{}, err
	}
	setup := ""
	if o.setup || o.noSetup {
		setup = setupValue(o.setup)
	}
	sCopy, rawCopy := settings, rawSettings
	req := engine.StartSessionRequest{
		Host:              h,
		DialInteractive:   true,
		Settings:          &sCopy,
		RawSettings:       &rawCopy,
		Agent:             o.agent,
		AgentExplicit:     cmd != nil && cmd.Flags().Changed("agent"),
		Argv:              m.userArgv,
		Dir:               o.dir,
		DirExplicit:       cmd != nil && cmd.Flags().Changed("dir"),
		MakeFolder:        o.mkdir,
		Name:              o.name,
		Worktree:          o.worktree,
		Base:              o.base,
		Inline:            o.inline,
		Task:              o.task,
		RemoveOnExit:      o.rm,
		RemoveWaitAttach:  o.rm && !o.detach && !m.countMode && !m.nonTTYExec,
		Wall:              m.wallLevel,
		Downgrade:         o.downgrade,
		Preset:            o.preset,
		Profile:           o.profile,
		Allow:             o.allow,
		Deny:              o.deny,
		Sets:              o.sets,
		Mounts:            o.mounts,
		Includes:          o.includes,
		Image:             o.image,
		KeepSystem:        o.keepSystem,
		Docker:            o.docker,
		In:                o.in,
		Setup:             setup,
		CPUs:              cpusFlag,
		CPUsSet:           hasCPUsFlag,
		Memory:            memFlag,
		MemorySet:         hasMemFlag,
		EnvFlags:          o.resources.envFlags,
		EnvFiles:          o.resources.envFiles,
		CopyFlags:         o.resources.copyFlags,
		SeedDirs:          o.resources.seedDirs,
		SeedDirty:         o.resources.seedDirty,
		Secrets:           o.secrets,
		Expose:            o.expose,
		SSHKeys:           o.sshKeys,
		AutoCandidate:     autoCand,
		AutoBaseNeed:      autoNeed,
		Interactive:       prompts(cmd).on,
		Terminal:          terminalInfo(cmd),
		RememberSetup:     cliRememberSetup,
		RememberGrants:    cliRememberGrants,
		ResolveRepoOrigin: resolveRemoteRepoOrigin,
		RuntimeManifest:   runtimeManifestFunc,
		ResolveInSession: func(rctx context.Context, conn *client.Conn, hostName, raw string) (string, error) {
			return resolveInSession(rctx, cmd, conn, hostName, raw)
		},
	}
	if autoCand != nil {
		req.PlacedBy = client.HostAuto
		req.PlaceReason = autoCand.Reason
		req.SkipImagePrepare = true
	} else if m.hostSource == "rule" && m.hostReason != "" {
		req.PlacedBy = "rule"
		req.PlaceReason = m.hostReason
	}
	return req, nil
}
