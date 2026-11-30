package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/wall"
)

// startCountSession optionally overrides session creation in `new --count` for
// tests that simulate partial refusal.
var startCountSession func(*cobra.Command, *client.Conn, client.Host, client.NewArgs, *preparedNewP114) (*client.Session, error)

type countErrorItem = schema.CountError

type parsedNewMode struct {
	countMode  bool
	nonTTYExec bool
	auto       bool
	userArgv   []string
	wallLevel  string
	host       client.Host
}

func validateNewRequest(cmd *cobra.Command, args []string, o *newOpts) (parsedNewMode, error) {
	warnOldNewFlags(cmd, *o)
	var m parsedNewMode
	m.countMode = cmd.Flags().Changed("count")
	if m.countMode && o.count < 1 {
		return m, &client.UserError{
			Msg:  fmt.Sprintf("--count: %d must be at least 1", o.count),
			Hint: "Pass a positive number of sessions, such as --count 4.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if dash := cmd.ArgsLenAtDash(); dash >= 0 && dash < len(args) {
		m.userArgv = args[dash:]
	}
	if err := checkNewAttachMode(cmd, o, &m); err != nil {
		return m, err
	}
	var err error
	if m.wallLevel, err = validateNewOpts(cmd, o); err != nil {
		return m, err
	}
	var hostArg string
	before := len(args)
	if dash := cmd.ArgsLenAtDash(); dash >= 0 {
		before = dash
	}
	if before == 1 {
		hostArg = args[0]
	}
	resolved, err := client.ResolveHost(client.ResolveHostOptions{
		Arg:     hostArg,
		Command: "new",
	})
	if err != nil {
		return m, err
	}
	if resolved.Auto {
		m.auto = true
		return m, nil
	}
	m.host = resolved.Host
	return m, nil
}

func resolveNewSessionLayers(ctx context.Context, cmd *cobra.Command, conn *client.Conn, h client.Host, rawSettings client.Settings, o newOpts, prep *preparedNewP114, effectiveFloor string) (*preparedNewLayers, error) {
	if o.in != "" {
		return nil, nil
	}
	repoOrigin := ""
	if prep != nil && prep.seeds != nil && len(prep.seeds.Items) == 1 && prep.seeds.Items[0].Origin != "" {
		repoOrigin = api.NormalizeRepoOrigin(prep.seeds.Items[0].Origin)
	}
	if repoOrigin == "" && len(rawSettings.Repos) > 0 && strings.TrimSpace(o.dir) != "" {
		repoOrigin = resolveRemoteRepoOrigin(ctx, conn, client.RemotePath(o.dir))
	}
	return prepareNewLayers(cmd, h, rawSettings, o, repoOrigin, effectiveFloor)
}

func checkNewAttachMode(cmd *cobra.Command, o *newOpts, m *parsedNewMode) error {
	if m.countMode || o.detach || o.dryRun {
		return nil
	}
	if o.asJSON {
		return needsDetach(cmd)
	}
	if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		return nil
	}
	if len(m.userArgv) > 0 {
		m.nonTTYExec = true
		return nil
	}
	return attachNeedsATerminal(cmd)
}

func loadStrictSettingsPair() (client.Settings, client.Settings, error) {
	settings, err := client.LoadSettingsStrict()
	if err != nil {
		return client.Settings{}, client.Settings{}, err
	}
	rawSettings, err := client.LoadSettingsRawStrict()
	if err != nil {
		return client.Settings{}, client.Settings{}, err
	}
	return settings, rawSettings, nil
}

type resolvedNewSession struct {
	conn      *client.Conn
	args      client.NewArgs
	wallPlan  client.WallPlan
	layerPrep *preparedNewLayers
}

func runNew(cmd *cobra.Command, args []string, o newOpts) error {
	// A broken config.toml may hide a lock, so stop before resolving layers or
	// secrets (isolation spec 8.2 rule 4, cli-spec 13.4).
	settings, rawSettings, err := loadStrictSettingsPair()
	if err != nil {
		return err
	}
	m, err := validateNewRequest(cmd, args, &o)
	if err != nil {
		return err
	}
	if m.auto {
		return runNewAuto(cmd, m, o, settings, rawSettings)
	}
	if err := checkNonAutoPlaceFlags(o); err != nil {
		return err
	}
	var prep *preparedNewP114
	if o.in == "" {
		prep, err = prepareNewP114(cmd, m.host, settings, o.dir, o.worktree, o.p114)
		if err != nil {
			return err
		}
		defer prep.cleanup()
	}
	res, err := dialAndPrepareNew(cmd, settings, rawSettings, &m, o, prep)
	if err != nil {
		return err
	}
	conn, a := res.conn, res.args

	if m.countMode {
		defer conn.Close()
		return runNewCount(cmd, conn, m.host, a, prep, o)
	}
	if m.nonTTYExec {
		return runNewNonTTYExec(cmd, conn, m.host, a, prep, m.userArgv, o.rm)
	}

	s, err := startNewWithP114(cmd, conn, m.host, a, prep)
	if err != nil {
		conn.Close()
		return err
	}
	// An address without a host finds the new session at once.
	client.RememberSession(m.host.Name, *s)
	conn.Close()
	return finishNewSingle(cmd, m.host, s, o)
}

func dialAndPrepareNew(cmd *cobra.Command, settings, rawSettings client.Settings, m *parsedNewMode, o newOpts, prep *preparedNewP114) (*resolvedNewSession, error) {
	askedWall := m.wallLevel
	if earlyWall, ewErr := earlyWallFromLayers(m.host, rawSettings, o, prep); ewErr != nil {
		return nil, ewErr
	} else if askedWall == "" && earlyWall != "" {
		askedWall = earlyWall
	}
	var wallPlan client.WallPlan
	wallResolved := o.in != ""
	if !wallResolved && (askedWall == "plain" || strings.TrimSpace(m.host.WallFloor) != "") {
		var err error
		wallPlan, err = client.ResolveWall(m.host, settings, askedWall, o.downgrade, nil)
		if err != nil {
			return nil, err
		}
		wallResolved = true
	}
	var sshKeyNames []string
	var values map[string]api.Secret
	var secretBinds map[string]api.SecretBind
	earlyRepoOrigin := ""
	if prep != nil && prep.seeds != nil && len(prep.seeds.Items) == 1 && prep.seeds.Items[0].Origin != "" {
		earlyRepoOrigin = api.NormalizeRepoOrigin(prep.seeds.Items[0].Origin)
	}
	if wallResolved {
		// Fetch the secrets first: a password manager may want a touch,
		// and a failing command should not cost a connection.
		var err error
		sshKeyNames, values, secretBinds, err = resolveNewSecrets(cmd.Context(), cmd, settings, &m.host, nil, o, wallPlan.Level, earlyRepoOrigin)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, m.host, true)
	if err != nil {
		return nil, err
	}
	client.DrainPendingPolicyForHost(ctx, m.host, conn, nil)
	fail := func(err error) (*resolvedNewSession, error) {
		conn.Close()
		return nil, err
	}
	if !wallResolved {
		wallPlan, err = client.ResolveWall(m.host, settings, askedWall, o.downgrade, func() (wall.Level, error) {
			return probeConnWallFloor(ctx, conn)
		})
		if err != nil {
			return fail(err)
		}
		sshKeyNames, values, secretBinds, err = resolveNewSecrets(ctx, cmd, settings, &m.host, conn, o, wallPlan.Level, earlyRepoOrigin)
		if err != nil {
			return fail(err)
		}
	}
	printWallNotices(cmd, wallPlan)
	layerPrep, err := resolveNewSessionLayers(ctx, cmd, conn, m.host, rawSettings, o, prep, wallPlan.Floor)
	if err != nil {
		return fail(err)
	}
	if err := reconcileNewLayers(ctx, cmd, conn, &m.host, settings, o, &wallPlan, prep, layerPrep, &sshKeyNames, &values, &secretBinds); err != nil {
		return fail(err)
	}
	cols, rows := termSize()
	a := client.TerminalArgs(client.NewArgs{
		Agent: o.agent, Cwd: client.RemotePath(o.dir), MakeFolder: o.mkdir, Name: o.name,
		Worktree: o.worktree, Base: o.base, Inline: o.inline,
		Secrets: values, SecretBinds: secretBinds, ExposedSecrets: o.expose, SSHKeys: sshKeyNames,
		Wall: wallPlan.Level, Downgrade: wallPlan.Downgraded,
		WallFloor: wallPlan.Floor, DowngradedFrom: wallPlan.DowngradedFrom,
		Preset: o.preset, Profile: o.profile, NetworkAllow: o.allow, NetworkDeny: o.deny,
		Image: o.image, KeepSystem: o.keepSystem, Docker: o.docker, Task: o.task,
		RemoveOnExit:     o.rm,
		RemoveWaitAttach: o.rm && !o.detach && !m.countMode && !m.nonTTYExec,
	}, cols, rows)
	applyMergedPolicyToNewArgs(&a, layerPrep)
	if perr := prepareNewSessionImage(cmd, conn, settings, wallPlan.Level, o, &a); perr != nil {
		return fail(perr)
	}
	if len(m.userArgv) > 0 {
		a.Argv = m.userArgv
	}
	if o.in != "" {
		if ierr := applyNewIn(ctx, cmd, conn, m.host.Name, o.in, &a); ierr != nil {
			return fail(ierr)
		}
	}
	if o.setup || o.noSetup {
		a.Setup = setupValue(o.setup)
	}
	return &resolvedNewSession{conn: conn, args: a, wallPlan: wallPlan, layerPrep: layerPrep}, nil
}

func prepareNewSessionImage(cmd *cobra.Command, conn *client.Conn, settings client.Settings, wallLevel string, o newOpts, a *client.NewArgs) error {
	if o.in != "" || wallLevel == "" || wallLevel == "none" || wallLevel == "plain" || strings.TrimSpace(a.Image) == "" {
		return nil
	}
	pctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	pin, err := conn.PrepareSessionImage(pctx, settings, a.Image)
	if err != nil {
		return err
	}
	if pin.NewlyPinned && !o.asJSON {
		say(cmd, "Pinned %s to %s.\n", pin.Ref, shortDigestCol(pin.Digest))
	}
	if !pin.IsDefault {
		a.Image = pin.HostImageArg()
	}
	return nil
}

func resolveNewSecrets(
	ctx context.Context,
	cmd *cobra.Command,
	settings client.Settings,
	h *client.Host,
	conn *client.Conn,
	o newOpts,
	wallLevel, repoOrigin string,
) ([]string, map[string]api.Secret, map[string]api.SecretBind, error) {
	secretNames := client.GatewaySecretNames(settings, *h, o.agent, wallLevel, o.secrets, o.expose)
	if wallLevel != "" && wallLevel != "none" {
		if effUnknown, effCls := client.ResolveEffectiveClassifier(settings, o.profile, repoOrigin); effUnknown == "classify" &&
			effCls.Judge == api.ClassifierJudgeModel && effCls.Key != "" && !slices.Contains(secretNames, effCls.Key) {
			secretNames = append(secretNames, effCls.Key)
		}
	}
	if err := client.CheckPlainSecretsNotSSHKeys(settings, secretNames); err != nil {
		return nil, nil, nil, err
	}
	if err := client.CheckSecretsDefined(settings, secretNames); err != nil {
		return nil, nil, nil, err
	}
	sshKeyNames, values, err := fetchNewSecretsAndSSHKeys(ctx, cmd, settings, h, conn, wallLevel, o.in, secretNames, o.sshKeys)
	if err != nil {
		return nil, nil, nil, err
	}
	return sshKeyNames, values, client.SecretBindsFor(settings, secretNames), nil
}

func finishNewSingle(cmd *cobra.Command, h client.Host, s *client.Session, o newOpts) error {
	if !o.detach {
		if !o.rm {
			return attach(cmd.Context(), h, s.ID, s.Name)
		}
		res, err := attachResult(cmd.Context(), h, s.ID, s.Name)
		if err != nil {
			return err
		}
		if res.Ended != nil {
			if ferr := finishThrowaway(cmd, h, s.ID); ferr != nil {
				return ferr
			}
			if res.Ended.ExitCode != 0 {
				return silentError{code: res.Ended.ExitCode}
			}
		}
		return nil
	}
	if o.asJSON {
		return printJSON(sessionObject(h.Name, *s))
	}
	say(cmd, "Started %s/%s (%s, %s).\n", shown(h.Name), shown(s.ID), shown(s.Name), shown(s.Agent))
	return nil
}

// runNewCount starts o.count sessions named <base>-1 to <base>-<n> without
// attaching (isolation spec 17.6, cli-spec 7.1).
func runNewCount(cmd *cobra.Command, conn *client.Conn, h client.Host, baseArgs client.NewArgs, prep *preparedNewP114, o newOpts) error {
	base := o.name
	if base == "" && prep != nil && prep.defaultName != "" {
		base = prep.defaultName
	}
	if base == "" {
		base = defaultCountBase(o.dir, o.agent)
	}
	type item struct {
		name    string
		session *client.Session
		err     error
	}
	results := make([]item, 0, o.count)
	started := 0
	var firstErr error
	startFn := startCountSession
	if startFn == nil {
		startFn = startNewWithP114
	}
	for i := 1; i <= o.count; i++ {
		sessName := fmt.Sprintf("%s-%d", base, i)
		a := baseArgs
		a.Name = sessName
		s, err := startFn(cmd, conn, h, a, prep)
		if err != nil {
			err = adjustNewCountNoRoomHint(err, o.count, started, a.Wall == api.LevelMicroVM)
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, item{name: sessName, err: err})
			continue
		}
		started++
		client.RememberSession(h.Name, *s)
		results = append(results, item{name: sessName, session: s})
	}
	if started == 0 && firstErr != nil {
		return firstErr
	}
	if o.asJSON {
		out := make([]any, 0, len(results))
		for _, r := range results {
			if r.err != nil {
				out = append(out, countErrorItem{V: schema.Version, Name: r.name, Error: reportErrorJSON(r.err, cmd)})
				continue
			}
			out = append(out, sessionObject(h.Name, *r.session))
		}
		if err := printJSON(out); err != nil {
			return err
		}
		if firstErr != nil {
			return silentError{code: exitCode(describe(firstErr, cmd).kind)}
		}
		return nil
	}
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(os.Stderr, "Failed %s on %s: %s.\n", shown(r.name), shown(h.Name), shown(describe(r.err, cmd).msg))
			continue
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(h.Name), shown(r.session.ID), shown(r.session.Name), shown(r.session.Agent))
	}
	if firstErr != nil {
		r := describe(firstErr, cmd)
		if r.try != "" {
			fmt.Fprintf(os.Stderr, "\nTry: %s\n", shown(r.try))
		}
		return silentError{code: exitCode(r.kind)}
	}
	return nil
}

// runNewNonTTYExec starts a session without attaching when `new ... -- <cmd>`
// runs without a terminal (such as in CI), executes userArgv through the
// session's exec stream, cleans up if rm is set, and exits with the command's
// exit code (isolation spec 17.6).
func runNewNonTTYExec(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs, prep *preparedNewP114, userArgv []string, rm bool) error {
	a.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
	a.RemoveOnExit = false
	a.RemoveWaitAttach = false
	s, err := startNewWithP114(cmd, conn, h, a, prep)
	if err != nil {
		conn.Close()
		return err
	}
	client.RememberSession(h.Name, *s)
	conn.Close()

	code, execErr := client.RunSessionExec(cmd.Context(), h, s, joinShellCommand(userArgv), cmd.InOrStdin(), os.Stdout, os.Stderr)
	if rm {
		if ferr := finishThrowaway(cmd, h, s.ID); ferr != nil && execErr == nil {
			execErr = ferr
		}
	} else {
		if serr := stopNonTTYExec(cmd, h, s.ID); serr != nil && execErr == nil {
			execErr = serr
		}
	}
	if execErr != nil {
		return execErr
	}
	if code != 0 {
		return silentError{code: code}
	}
	return nil
}

// stopNonTTYExec stops the placeholder sleep session after a non-TTY
// `new -- <command>` run finishes without `--rm`, leaving the session stopped
// with its workspace and commits on disk instead of leaking a running process.
func stopNonTTYExec(cmd *cobra.Command, h client.Host, id string) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 30*time.Second)
	defer cancel()
	conn, err := client.Dial(sctx, h, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Stop(sctx, id)
	return err
}

// finishThrowaway calls session.finish for a `new --rm` session and prints the
// stop note when unpulled commits kept the session instead of removing it.
func finishThrowaway(cmd *cobra.Command, h client.Host, id string) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 30*time.Second)
	defer cancel()
	conn, err := client.Dial(fctx, h, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	res, err := conn.FinishSession(fctx, id)
	if err != nil {
		return err
	}
	if res.Action == "removed" {
		client.ForgetSession(h.Name, id)
		return nil
	}
	if res.Message != "" {
		say(cmd, "%s.\n", shown(res.Message))
	}
	return nil
}
