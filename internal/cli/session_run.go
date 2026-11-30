package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// startCountSession optionally overrides session creation in `new --count` for
// tests that simulate partial refusal.
var startCountSession func(*cobra.Command, *client.Conn, client.Host, client.NewArgs, *preparedNewP114) (*client.Session, error)

type countErrorItem = schema.CountError

type parsedNewMode struct {
	countMode  bool
	nonTTYExec bool
	auto       bool
	machine    string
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
	if cmd.Flags().Changed("machine") || strings.TrimSpace(o.machine) != "" {
		prov, merr := validateNewMachineFlag(*o, hostArg)
		if merr != nil {
			return m, merr
		}
		m.machine = prov
		return m, nil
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

func checkNewAttachMode(cmd *cobra.Command, o *newOpts, m *parsedNewMode) error {
	if m.countMode || o.detach || o.dryRun {
		return nil
	}
	if o.asJSON {
		return needsDetach(cmd)
	}
	if ioOf(cmd).IsTerminal() {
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
	if m.machine != "" {
		return runNewMachine(cmd, m, o, settings, rawSettings)
	}
	if err := checkNonAutoPlaceFlags(o); err != nil {
		return err
	}
	req, err := buildCLIStartRequest(cmd, m.host, settings, rawSettings, m, o, nil, nil)
	if err != nil {
		return err
	}
	eng := appFrom(cmd).engine
	obs := sessionObserver(cmd)
	prep, err := eng.PrepareSessionStart(cmd.Context(), req, obs)
	if err != nil {
		return err
	}
	defer prep.Close()

	if m.countMode {
		return runNewCount(cmd, eng, prep, o, obs)
	}
	if m.nonTTYExec {
		return runNewNonTTYExec(cmd, eng, prep, m.userArgv, o.rm, obs)
	}

	started, err := eng.StartPreparedSession(cmd.Context(), prep, nil, obs)
	if err != nil {
		return err
	}
	prep.Close()
	return finishNewSingle(cmd, started.Host, started.Session, o)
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
		return printJSONCmd(cmd, sessionObject(h.Name, *s))
	}
	say(cmd, "Started %s/%s (%s, %s).\n", shown(h.Name), shown(s.ID), shown(s.Name), shown(s.Agent))
	return nil
}

func startOneCountSession(cmd *cobra.Command, eng *engine.Engine, prep *engine.PreparedSessionStart, sessName string, obs engine.Observer) (*client.Session, error) {
	if startCountSession != nil {
		a := prep.Args
		a.Name = sessName
		cc, _ := prep.Conn.(*client.Conn)
		s, err := startCountSession(cmd, cc, prep.Host, a, prep.Resources)
		if err == nil && s != nil {
			client.RememberSession(prep.Host.Name, *s)
		}
		return s, err
	}
	res, err := eng.StartPreparedSession(cmd.Context(), prep, func(a *client.NewArgs) {
		a.Name = sessName
	}, obs)
	if err != nil || res == nil {
		return nil, err
	}
	return res.Session, nil
}

// runNewCount starts o.count sessions named <base>-1 to <base>-<n> without
// attaching (isolation spec 17.6, cli-spec 7.1).
func runNewCount(cmd *cobra.Command, eng *engine.Engine, prep *engine.PreparedSessionStart, o newOpts, obs engine.Observer) error {
	h := prep.Host
	base := o.name
	if base == "" && prep.Resources != nil && prep.Resources.DefaultName != "" {
		base = prep.Resources.DefaultName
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
	for i := 1; i <= o.count; i++ {
		sessName := fmt.Sprintf("%s-%d", base, i)
		s, err := startOneCountSession(cmd, eng, prep, sessName, obs)
		if err != nil {
			err = adjustNewCountNoRoomHint(err, o.count, started, prep.Args.Wall == api.LevelMicroVM)
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, item{name: sessName, err: err})
			continue
		}
		started++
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
		if err := printJSONCmd(cmd, out); err != nil {
			return err
		}
		if firstErr != nil {
			return silentError{code: exitCode(describe(firstErr, cmd).kind)}
		}
		return nil
	}
	for _, r := range results {
		if r.err != nil {
			errPrintf(cmd, "Failed %s on %s: %s.\n", shown(r.name), shown(h.Name), shown(describe(r.err, cmd).msg))
			continue
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(h.Name), shown(r.session.ID), shown(r.session.Name), shown(r.session.Agent))
	}
	if firstErr != nil {
		r := describe(firstErr, cmd)
		if r.try != "" {
			errPrintf(cmd, "\nTry: %s\n", shown(r.try))
		}
		return silentError{code: exitCode(r.kind)}
	}
	return nil
}
