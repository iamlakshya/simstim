package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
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

type agentStartAutoOpts struct {
	candidate client.Candidate
	baseNeed  api.Need
}

func startAgentFolderSession(cmd *cobra.Command, h client.Host, settings client.Settings, a agents.Agent, laptopDir, wallLevel, setupMode string, continueConv bool, agentArgs []string, placedBy, placeReason string) (*client.Session, error) {
	return startAgentFolderSessionOpts(cmd, h, settings, a, laptopDir, wallLevel, setupMode, continueConv, agentArgs, placedBy, placeReason, nil)
}

type agentStartResolved struct {
	wallPlan    client.WallPlan
	sshKeyNames []string
	values      map[string]api.Secret
	secretBinds map[string]api.SecretBind
}

func dialAndResolveAgentStart(
	cmd *cobra.Command,
	h client.Host,
	settings client.Settings,
	agentKind, wallLevel, repoOrigin string,
	autoOpts *agentStartAutoOpts,
) (*client.Conn, agentStartResolved, error) {
	if autoOpts != nil {
		wallLevel = client.ResolveAutoStartWall(autoOpts.candidate, autoOpts.baseNeed)
	}
	deferWallForRuntime := autoOpts != nil && autoOpts.candidate.NeedsRuntime

	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	var res agentStartResolved
	var err error
	wallResolved := false
	if !deferWallForRuntime && (wallLevel == "plain" || strings.TrimSpace(h.WallFloor) != "") {
		res.wallPlan, err = client.ResolveWall(h, settings, wallLevel, false, nil)
		if err != nil {
			return nil, res, err
		}
		res.sshKeyNames, res.values, res.secretBinds, err = resolveNewSecrets(baseCtx, cmd, settings, &h, nil, newOpts{agent: agentKind}, res.wallPlan.Level, repoOrigin)
		if err != nil {
			return nil, res, err
		}
		wallResolved = true
	}

	ctx, cancel := context.WithTimeout(baseCtx, 60*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		return nil, res, err
	}

	if deferWallForRuntime && conn.HasFeature("runtime") {
		if rerr := ensureCandidateRuntime(baseCtx, ctx, cmd, conn, h, autoOpts.candidate); rerr != nil {
			conn.Close()
			return nil, res, rerr
		}
	}

	if !wallResolved {
		res.wallPlan, err = client.ResolveWall(h, settings, wallLevel, false, func() (wall.Level, error) {
			return probeConnWallFloor(ctx, conn)
		})
		if err != nil {
			conn.Close()
			return nil, res, err
		}
		res.sshKeyNames, res.values, res.secretBinds, err = resolveNewSecrets(ctx, cmd, settings, &h, conn, newOpts{agent: agentKind}, res.wallPlan.Level, repoOrigin)
		if err != nil {
			conn.Close()
			return nil, res, err
		}
	}
	return conn, res, nil
}

func agentAutoNeedPtr(autoOpts *agentStartAutoOpts) *api.Need {
	if autoOpts == nil {
		return nil
	}
	need := autoOpts.candidate.Need
	if need.Memory == 0 && need.MinLevel == "" {
		need = autoOpts.baseNeed
	}
	return &need
}

func startAgentFolderSessionOpts(cmd *cobra.Command, h client.Host, settings client.Settings, a agents.Agent, laptopDir, wallLevel, setupMode string, continueConv bool, agentArgs []string, placedBy, placeReason string, autoOpts *agentStartAutoOpts) (*client.Session, error) {
	hooks := activeLocalHooks
	if hooks.PrepareMirror == nil {
		hooks.PrepareMirror = defaultPrepareLocalMirror
	}
	plan, err := hooks.PrepareMirror(cmd.Context(), cmd, h, settings, a, laptopDir)
	if err != nil {
		return nil, err
	}
	defer plan.cleanup()

	repoOrigin := agentFolderRepoOrigin(plan)
	conn, res, err := dialAndResolveAgentStart(cmd, h, settings, a.Kind, wallLevel, repoOrigin, autoOpts)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	printWallNotices(cmd, res.wallPlan)
	cols, rows := termSize()
	cwd, name := "~", defaultCountBase(laptopDir, a.Kind)
	if plan != nil && plan.Cwd != "" {
		cwd = plan.Cwd
	}
	if plan != nil && plan.DefaultName != "" {
		name = plan.DefaultName
	}
	effUnknown, clsCfg := resolveAgentFolderClassifier(settings, repoOrigin)
	newArgs := client.TerminalArgs(client.NewArgs{
		Agent:          a.Kind,
		AgentArgs:      agentArgs,
		Continue:       continueConv,
		Cwd:            cwd,
		Name:           name,
		Inline:         settings.Agents.Inline,
		Setup:          setupMode,
		Secrets:        res.values,
		SecretBinds:    res.secretBinds,
		SSHKeys:        res.sshKeyNames,
		Wall:           res.wallPlan.Level,
		Downgrade:      res.wallPlan.Downgraded,
		WallFloor:      res.wallPlan.Floor,
		DowngradedFrom: res.wallPlan.DowngradedFrom,
		NetworkUnknown: effUnknown,
		Classifier:     clsCfg,
		Need:           agentAutoNeedPtr(autoOpts),
		PlacedBy:       placedBy,
		PlaceReason:    placeReason,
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

func buildAgentAutoPlaceRequest(agentKind, wallLevel string, settings client.Settings) (client.PlaceRequest, error) {
	minLevel, err := client.ResolveAutoMinLevel(settings, wallLevel)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	sizes, err := client.ResolveSandboxSizes(settings, client.Host{})
	if err != nil {
		return client.PlaceRequest{}, err
	}
	defCPUs, defMem := agents.DefaultSize(agentKind)
	mem := sizes.Memory
	if mem <= 0 {
		if sm, serr := client.SettingsMemoryMax(settings); serr == nil && sm > 0 {
			mem = sm
		} else {
			mem = defMem
		}
	}
	cpus := sizes.CPUs
	if cpus <= 0 {
		cpus = defCPUs
	}
	img := strings.TrimSpace(settings.Sandbox.Image)
	if img == "" {
		img = image.DefaultRef + "@" + image.DefaultDigest
	}
	secretNames := client.GatewaySecretNames(settings, client.Host{}, agentKind, minLevel, settings.Sandbox.Secrets, nil)
	sshKeys, err := client.MergeSSHKeyLayers(settings.Sandbox.SSHKeys, nil, nil)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	return client.PlaceRequest{
		Settings: settings,
		Need: api.Need{
			Memory:   mem,
			CPUs:     cpus,
			Disk:     sizes.DiskMax,
			MinLevel: minLevel,
			Image:    img,
		},
		Secrets: append(append([]string(nil), secretNames...), sshKeys...),
	}, nil
}

func agentAutoPlaceHooks(cmd *cobra.Command, startFn func(context.Context, client.Candidate) (*client.Session, error)) client.PlaceHooks {
	return client.PlaceHooks{
		FetchFacts: autoFetchFacts,
		FetchFresh: autoFetchFresh,
		OnWarning: func(msg string) {
			note(cmd, "prepared_drift", msg)
		},
		ConfirmPaidWake: func(h client.Host) (bool, error) {
			p := prompts(cmd)
			q := fmt.Sprintf("No awake host can take it. Wake %s (%s, billed while it runs)?", h.Name, h.WakeDescription())
			return p.confirm(qAllowWake, q, "a yes to wake "+h.Name)
		},
		Wake: func(ctx context.Context, h client.Host) error {
			say(cmd, "Waking %s…\n", shown(h.Name))
			return autoWakeHost(ctx, h)
		},
		Start: startFn,
	}
}

// startAgentAutoSession places and starts a `run --host auto` session with
// retry on no_room/busy/draining, runtime delivery and Need propagation.
func startAgentAutoSession(
	cmd *cobra.Command,
	a agents.Agent,
	settings client.Settings,
	hosts []client.Host,
	laptopDir, wallLevel, setupMode string,
	agentArgs []string,
) (client.Host, *client.Session, error) {
	return startAgentAutoSessionOpts(cmd, a, settings, hosts, laptopDir, wallLevel, setupMode, false, agentArgs)
}

func startAgentAutoSessionOpts(
	cmd *cobra.Command,
	a agents.Agent,
	settings client.Settings,
	hosts []client.Host,
	laptopDir, wallLevel, setupMode string,
	continueConv bool,
	agentArgs []string,
) (client.Host, *client.Session, error) {
	req, err := buildAgentAutoPlaceRequest(a.Kind, wallLevel, settings)
	if err != nil {
		return client.Host{}, nil, err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := client.Place(ctx, hosts, req, agentAutoPlaceHooks(cmd, func(_ context.Context, c client.Candidate) (*client.Session, error) {
		return startAgentFolderSessionOpts(cmd, c.Host, settings, a, laptopDir, wallLevel, setupMode, continueConv, agentArgs, client.HostAuto, c.Reason, &agentStartAutoOpts{ //nolint:contextcheck // startAgentFolderSessionOpts reads cmd.Context(), matching Place
			candidate: c,
			baseNeed:  req.Need,
		})
	}))
	if err != nil {
		return client.Host{}, nil, err
	}
	return out.Chosen.Host, out.Session, nil
}

// resolveAgentAutoHost picks a host via `new auto` placement for `run` when
// `--host auto`, DefaultHostEnv()=auto, or `host default auto` is active.
func resolveAgentAutoHost(cmd *cobra.Command, agentKind, wallLevel string, settings client.Settings, hosts []client.Host) (client.Host, string, string, error) {
	req, err := buildAgentAutoPlaceRequest(agentKind, wallLevel, settings)
	if err != nil {
		return client.Host{}, "", "", err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := client.Place(ctx, hosts, req, agentAutoPlaceHooks(cmd, nil))
	if err != nil {
		return client.Host{}, "", "", err
	}
	return out.Chosen.Host, out.Chosen.Reason, out.ReservationID, nil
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
