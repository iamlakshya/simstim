package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/proto"
)

// tryReuseFolderSession dials h and returns the remembered session ready to
// attach (waking or resuming it when stopped or ended), or nil if the session
// no longer exists on h.
func tryReuseFolderSession(cmd *cobra.Command, h client.Host, a agents.Agent, laptopDir string, rec client.FolderSession, wallLevel, setupMode string) (*client.Session, error) {
	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	list, err := listSessions(ctx, conn)
	if err != nil {
		return nil, err
	}
	storeOf(cmd).RememberLists(map[string]client.HostList{h.Name: {Sessions: list, At: time.Now()}})

	s := byID(list, rec.SessionID)
	if s == nil {
		if ferr := storeOf(cmd).ForgetFolderSession(rec.Folder, rec.Agent, rec.Host); ferr != nil && !errors.Is(ferr, os.ErrNotExist) {
			errPrintf(cmd, "Warning: could not remove the stale folder mapping for %s: %s.\n",
				client.CommandTarget(rec.Host, rec.SessionID), client.CleanLine(ferr.Error()))
		}
		return nil, nil
	}
	if wallLevel != "" {
		note(cmd, "flags_unused", fmt.Sprintf("Re-attaching to %s on %s; --wall applies only with --new.", shownShort(nameOf(*s)), shownShort(h.Name)))
	}
	if setupMode != "" {
		flagName := "--no-setup-script"
		if setupMode == api.SetupRun {
			flagName = "--setup-script"
		}
		note(cmd, "flags_unused", fmt.Sprintf("Re-attaching to %s on %s; %s applies only with --new.", shownShort(nameOf(*s)), shownShort(h.Name), flagName))
	}
	if err := drainPendingPolicyForAttach(ctx, h, conn); err != nil {
		return nil, err
	}
	if !client.Ended(*s) {
		if s.CopiesPending {
			if err := resendPendingCopies(ctx, conn, h, s); err != nil {
				return nil, err
			}
		}
		return s, nil
	}
	if !conn.HasFeature("resume") {
		return nil, endedError(h, *s)
	}
	resumeArgs := client.ResumeArgs{}
	if prepResume := localHooksFor(cmd).PrepareResume; prepResume != nil {
		if err := prepResume(ctx, cmd, h, a, laptopDir, &resumeArgs); err != nil {
			return nil, err
		}
	}
	say(cmd, "Resuming %s on %s…\n", shownShort(nameOf(*s)), shownShort(h.Name))
	f := found{host: h, conn: conn, list: list, s: s}
	res, now, err := resumeRacing(ctx, cmd, f, resumeArgs, nil, secretTerminal(cmd))
	if now != nil {
		return now, nil
	}
	if err != nil {
		return nil, err
	}
	debugStopped(cmd, h, res)
	return &res.Session, nil
}

type agentStartAutoOpts struct {
	candidate client.Candidate
	baseNeed  api.Need
}

func startAgentFolderSessionOpts(cmd *cobra.Command, h client.Host, settings, rawSettings client.Settings, a agents.Agent, laptopDir, wallLevel, setupMode string, continueConv bool, agentArgs []string, placedBy, placeReason string, autoOpts *agentStartAutoOpts) (*client.Session, error) {
	hooks := localHooksFor(cmd)
	if hooks.PrepareMirror == nil {
		hooks.PrepareMirror = defaultPrepareLocalMirror
	}
	engHooks := hooks.toEngine(cmd)
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	var autoCand *client.Candidate
	var autoNeed *api.Need
	if autoOpts != nil {
		c := autoOpts.candidate
		n := autoOpts.baseNeed
		autoCand, autoNeed = &c, &n
	}
	res, err := appFrom(cmd).engine.StartAgentFolderSession(ctx, engine.AgentFolderSessionRequest{
		Host:            h,
		Settings:        settings,
		RawSettings:     &rawSettings,
		Agent:           a,
		LaptopDir:       laptopDir,
		DefaultName:     defaultCountBase(laptopDir, a.Kind),
		WallLevel:       wallLevel,
		SetupMode:       setupMode,
		Continue:        continueConv,
		AgentArgs:       agentArgs,
		PlacedBy:        placedBy,
		PlaceReason:     placeReason,
		AutoCandidate:   autoCand,
		AutoBaseNeed:    autoNeed,
		Terminal:        terminalInfo(cmd),
		Interactive:     prompts(cmd).on,
		Hooks:           &engHooks,
		RuntimeManifest: runtimeManifestFunc,
	}, sessionObserver(cmd))
	if err != nil {
		return nil, err
	}
	return res.Session, nil
}

func attachAgentSession(cmd *cobra.Command, h client.Host, s client.Session, a agents.Agent, laptopDir, pullMode string, syncOn, rememberOnDetach bool) error {
	hooks := localHooksFor(cmd)
	var syncHandle localSyncHandle
	syncActive := false
	if syncOn {
		startSync := hooks.StartSync
		if startSync == nil {
			startSync = defaultStartLocalSync
		}
		var err error
		syncHandle, err = startSync(cmd.Context(), cmd, h, s, laptopDir)
		if err != nil {
			warnSyncStartFailed(cmd, err)
		} else {
			syncActive = true
			if syncHandle != nil {
				defer func() {
					sctx, scancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 15*time.Second)
					defer scancel()
					if serr := syncHandle.Stop(sctx); serr != nil {
						warnSyncStopFailed(cmd, h, s, serr)
					}
				}()
			}
		}
	}

	res, err := attachResult(cmd.Context(), h, s.ID, s.Name)
	if err != nil {
		return err
	}
	if rememberOnDetach && res.Detached && res.Ended == nil {
		rememberFolderSessionOrWarn(cmd, client.FolderSession{
			Folder:    laptopDir,
			Agent:     a.Kind,
			Host:      h.Name,
			SessionID: s.ID,
			Name:      s.Name,
		})
	}

	code := endedExitCode(res.Ended)
	if post := hooks.PostAttach; post != nil {
		if perr := post(cmd.Context(), cmd, localAttachOutcome{
			Host:        h,
			Session:     s,
			LaptopDir:   laptopDir,
			Agent:       a,
			PullMode:    pullMode,
			SyncEnabled: syncActive,
			Detached:    res.Detached,
			Ended:       res.Ended != nil,
			ExitCode:    code,
		}); perr != nil {
			return perr
		}
	}
	if code != 0 {
		return silentError{code: code}
	}
	return nil
}

func warnSyncStartFailed(cmd *cobra.Command, err error) {
	rep := describe(err, cmd)
	msg := client.CleanLine(rep.msg)
	if msg == "" {
		msg = "live two-way sync could not start"
	}
	try := client.CleanLine(rep.try)
	if try == "" {
		try = "Run without --sync to pull changes on detach instead."
	}
	errPrintf(cmd, "Warning: %s. Attaching without live sync.\nTry: %s\n", msg, try)
}

func warnSyncStopFailed(cmd *cobra.Command, h client.Host, s client.Session, err error) {
	msg := client.CleanLine(err.Error())
	try := "Run `mutagen sync list` and `mutagen sync terminate` if files are still syncing."
	var ue *client.UserError
	if errors.As(err, &ue) {
		if m := client.CleanLine(ue.Msg); m != "" {
			msg = m
		}
		if t := client.CleanLine(ue.Hint); t != "" {
			try = t
		}
	}
	errPrintf(cmd, "Warning: live two-way sync for %s on %s did not stop cleanly: %s.\nTry: %s\n",
		shownShort(nameOf(s)), shownShort(h.Name), msg, try)
}

func rememberFolderSessionOrWarn(cmd *cobra.Command, rec client.FolderSession) {
	if err := storeOf(cmd).RememberFolderSession(rec); err != nil {
		target := client.CommandTarget(rec.Host, rec.SessionID)
		errPrintf(cmd, "Warning: could not save the folder mapping for %s: %s.\nTry: Attach directly with %s attach %s.\n",
			target, client.CleanLine(err.Error()), brand.Name, target)
	}
}

// misplacedRunFlagHint builds the Try: hint when `run` sees an unknown leading
// flag before the agent's name (decision 0063). It moves an unambiguously
// identified agent name ahead of its own flags while preserving any valid
// leading run flags, and falls back to helpOf(cmd) when no single agent is
// identifiable or the rebuilt command cannot reach the terminal whole.
func misplacedRunFlagHint(cmd *cobra.Command, o agentRunOpts, prefix, rest []string) string {
	if o.host != "" && o.host != "-" && o.host != client.HostAuto && !client.ValidHostName(o.host) {
		return helpOf(cmd)
	}
	kinds := runAgentKinds()
	agentIdx := -1
	for i, w := range rest {
		if w == "--" {
			break
		}
		if slices.Contains(kinds, w) {
			if agentIdx != -1 {
				return helpOf(cmd)
			}
			agentIdx = i
		}
	}
	if agentIdx < 0 {
		return helpOf(cmd)
	}
	words := make([]string, 0, len(prefix)+len(rest))
	words = append(words, prefix...)
	words = append(words, rest[agentIdx])
	words = append(words, rest[:agentIdx]...)
	words = append(words, rest[agentIdx+1:]...)
	for _, w := range words {
		if !whole(w) {
			return helpOf(cmd)
		}
	}
	hint := brand.Name + " run " + joinWords(words)
	if !whole(hint) {
		return helpOf(cmd)
	}
	return hint
}

func endedExitCode(e *proto.Ended) int {
	if e == nil {
		return 0
	}
	if e.ExitCode > 0 {
		return e.ExitCode
	}
	if e.ExitCode < 0 {
		return 1
	}
	if e.OOM || e.Signal != "" {
		return 1
	}
	return 0
}

func startAgentAutoSessionOpts(
	cmd *cobra.Command,
	a agents.Agent,
	settings, rawSettings client.Settings,
	hosts []client.Host,
	laptopDir, wallLevel, setupMode string,
	continueConv bool,
	agentArgs []string,
) (client.Host, *client.Session, error) {
	req, err := client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings: settings,
		WallFlag: wallLevel,
		Agent:    a.Kind,
	})
	if err != nil {
		return client.Host{}, nil, err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := client.Place(ctx, hosts, req, autoPlaceHooks(cmd, func(_ context.Context, c client.Candidate) (*client.Session, error) {
		return startAgentFolderSessionOpts(cmd, c.Host, settings, rawSettings, a, laptopDir, wallLevel, setupMode, continueConv, agentArgs, client.HostAuto, c.Reason, &agentStartAutoOpts{ //nolint:contextcheck // startAgentFolderSessionOpts reads cmd.Context(), matching Place
			candidate: c,
			baseNeed:  req.Need,
		})
	}))
	if err != nil {
		return client.Host{}, nil, err
	}
	return out.Chosen.Host, out.Session, nil
}

func defaultAutoWakeHost(ctx context.Context, h client.Host) error {
	wctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	if h.Machine != nil {
		_, err := client.HostTransport(wctx, h, false)
		return err
	}
	if h.Provider != nil && strings.TrimSpace(h.Provider.Script) != "" {
		conn, err := client.Dial(wctx, h, false)
		if err != nil {
			return err
		}
		conn.Close()
		return nil
	}
	return &client.UserError{
		Msg:  h.Name + " cannot be woken automatically",
		Hint: brand.Name + " host status " + client.ShellQuote(h.Name),
		Code: "no_wake",
	}
}
