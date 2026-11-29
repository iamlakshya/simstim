package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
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
	client.RememberLists(map[string]client.HostList{h.Name: {Sessions: list, At: time.Now()}})

	s := byID(list, rec.SessionID)
	if s == nil {
		_ = client.ForgetFolderSession(rec.Folder, rec.Agent, rec.Host)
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
	if prepResume := activeLocalHooks.PrepareResume; prepResume != nil {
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

func startAgentFolderSession(cmd *cobra.Command, h client.Host, settings client.Settings, a agents.Agent, laptopDir, wallLevel, setupMode string, agentArgs []string) (*client.Session, error) {
	hooks := activeLocalHooks
	if hooks.PrepareMirror == nil {
		hooks.PrepareMirror = defaultPrepareLocalMirror
	}
	plan, err := hooks.PrepareMirror(cmd.Context(), cmd, h, settings, a, laptopDir)
	if err != nil {
		return nil, err
	}
	defer plan.cleanup()

	var wallPlan client.WallPlan
	wallResolved := false
	if wallLevel == "plain" || strings.TrimSpace(h.WallFloor) != "" {
		wallPlan, err = client.ResolveWall(h, settings, wallLevel, false, nil)
		if err != nil {
			return nil, err
		}
		wallResolved = true
	}

	repoOrigin := agentFolderRepoOrigin(plan)
	var sshKeyNames []string
	var values map[string]api.Secret
	var secretBinds map[string]api.SecretBind
	if wallResolved {
		sshKeyNames, values, secretBinds, err = resolveNewSecrets(cmd.Context(), cmd, settings, &h, nil, newOpts{agent: a.Kind}, wallPlan.Level, repoOrigin)
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		cancel()
		return nil, err
	}
	defer conn.Close()

	if !wallResolved {
		wallPlan, err = client.ResolveWall(h, settings, wallLevel, false, func() (wall.Level, error) {
			return probeConnWallFloor(ctx, conn)
		})
		if err != nil {
			cancel()
			return nil, err
		}
		sshKeyNames, values, secretBinds, err = resolveNewSecrets(ctx, cmd, settings, &h, conn, newOpts{agent: a.Kind}, wallPlan.Level, repoOrigin)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	cancel()

	printWallNotices(cmd, wallPlan)
	cols, rows := termSize()
	cwd := "~"
	name := defaultCountBase(laptopDir, a.Kind)
	if plan != nil {
		if plan.Cwd != "" {
			cwd = plan.Cwd
		}
		if plan.DefaultName != "" {
			name = plan.DefaultName
		}
	}
	effUnknown, clsCfg := resolveAgentFolderClassifier(settings, repoOrigin)
	newArgs := client.TerminalArgs(client.NewArgs{
		Agent:          a.Kind,
		AgentArgs:      agentArgs,
		Cwd:            cwd,
		Name:           name,
		Inline:         settings.Agents.Inline,
		Setup:          setupMode,
		Secrets:        values,
		SecretBinds:    secretBinds,
		SSHKeys:        sshKeyNames,
		Wall:           wallPlan.Level,
		Downgrade:      wallPlan.Downgraded,
		WallFloor:      wallPlan.Floor,
		DowngradedFrom: wallPlan.DowngradedFrom,
		NetworkUnknown: effUnknown,
		Classifier:     clsCfg,
	}, cols, rows)
	if plan != nil && plan.PrepareArgs != nil {
		plan.PrepareArgs(&newArgs)
	}
	var s *client.Session
	if plan != nil && plan.StartSession != nil {
		s, err = plan.StartSession(cmd.Context(), conn, h, newArgs)
	} else {
		var prep *preparedNewP114
		if plan != nil {
			prep = plan.Prep
		}
		s, err = startNewWithP114(cmd, conn, h, newArgs, prep)
	}
	if err != nil {
		return nil, err
	}
	client.RememberSession(h.Name, *s)
	return s, nil
}

func attachAgentSession(cmd *cobra.Command, h client.Host, s client.Session, a agents.Agent, laptopDir, pullMode string, syncOn, rememberOnDetach bool) error {
	hooks := activeLocalHooks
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
					_ = syncHandle.Stop(sctx)
				}()
			}
		}
	}

	stopPorts := startAgentPortForwarder(cmd.Context(), h, s.ID, api.IsWalled(s.Wall))
	res, err := attachResult(cmd.Context(), h, s.ID, s.Name)
	stopPorts()
	if err != nil {
		return err
	}
	if rememberOnDetach && res.Detached && res.Ended == nil {
		_ = client.RememberFolderSession(client.FolderSession{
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
	fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s. Attaching without live sync.\nTry: %s\n", msg, try)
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

func agentFolderRepoOrigin(plan *localMirrorPlan) string {
	if plan != nil && plan.Prep != nil && plan.Prep.seeds != nil && len(plan.Prep.seeds.Items) == 1 {
		return api.NormalizeRepoOrigin(plan.Prep.seeds.Items[0].Origin)
	}
	return ""
}

func resolveAgentFolderClassifier(settings client.Settings, repoOrigin string) (string, *api.ClassifierConfig) {
	effUnknown, effCls := client.ResolveEffectiveClassifier(settings, "", repoOrigin)
	if effUnknown == "classify" || effCls.Judge != "" || effCls.Endpoint != "" || effCls.Command != "" {
		cp := effCls
		return effUnknown, &cp
	}
	return effUnknown, nil
}
