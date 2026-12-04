package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// maxNewCount caps the number of sessions started by one `new --count` batch
// so unchecked values cannot trigger unbounded slice allocation.
const maxNewCount = 64

// startCountSession optionally overrides session creation in `new --count` for
// tests that simulate partial refusal.
var startCountSession func(*cobra.Command, *client.Conn, client.Host, client.NewArgs, *preparedSessionResources) (*client.Session, error)

type countErrorItem = schema.CountError

type parsedNewMode struct {
	countMode  bool
	nonTTYExec bool
	auto       bool
	machine    string
	userArgv   []string
	wallLevel  string
	host       client.Host
	candidates []client.Host
	hostSource string
	hostReason string
	ruleLabel  string
}

func validateNewRequest(cmd *cobra.Command, args []string, o *newOpts, rawSettings client.Settings) (parsedNewMode, error) {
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
	if m.countMode && o.count > maxNewCount {
		return m, &client.UserError{
			Msg:  fmt.Sprintf("--count: %d exceeds the maximum of %d sessions per command", o.count, maxNewCount),
			Hint: fmt.Sprintf("Pass a count between 1 and %d, such as --count 4.", maxNewCount),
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
	resolved, err := resolveNewHostTarget(cmd, hostArg, *o, rawSettings)
	if err != nil {
		return m, err
	}
	m.hostSource = resolved.Source
	m.hostReason = resolved.Reason
	m.ruleLabel = resolved.RuleLabel
	if resolved.Auto {
		m.auto = true
		return m, nil
	}
	m.host = resolved.Host
	m.candidates = resolved.Candidates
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

func loadStrictSettingsPair(st *client.Store) (client.Settings, client.Settings, error) {
	return st.LoadSettingsPairStrict()
}

func runNew(cmd *cobra.Command, args []string, o newOpts) error {
	// A broken config.toml may hide a lock, so stop before resolving layers or
	// secrets (isolation spec 8.2 rule 4, cli-spec 13.4).
	settings, rawSettings, err := loadStrictSettingsPair(storeOf(cmd))
	if err != nil {
		return err
	}
	m, err := validateNewRequest(cmd, args, &o, rawSettings)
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
	return runNewOnCandidates(cmd, m, o, settings, rawSettings)
}

func finishNewSingle(cmd *cobra.Command, h client.Host, s *client.Session, o newOpts) error {
	if o.detach {
		if o.asJSON {
			return printJSONCmd(cmd, sessionObject(h.Name, *s))
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(h.Name), shown(s.ID), shown(s.Name), shown(s.Agent))
		return nil
	}
	if !o.rm {
		return attach(cmd.Context(), h, s.ID, s.Name)
	}
	res, err := attachResult(cmd.Context(), h, s.ID, s.Name)
	if err != nil {
		return err
	}
	if res.Ended == nil {
		return nil
	}
	if ferr := finishThrowaway(cmd, h, s.ID); ferr != nil {
		return ferr
	}
	if res.Ended.ExitCode != 0 {
		return silentError{code: res.Ended.ExitCode}
	}
	return nil
}

func startOneCountSession(cmd *cobra.Command, eng *engine.Engine, prep *engine.PreparedSessionStart, sessName string, obs engine.Observer) (*client.Session, error) {
	if startCountSession != nil {
		a := prep.Args
		a.Name = sessName
		cc, _ := prep.Conn.(*client.Conn)
		s, err := startCountSession(cmd, cc, prep.Host, a, prep.Resources)
		if err == nil && s != nil {
			storeOf(cmd).RememberSession(prep.Host.Name, *s)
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
// attaching (isolation spec 17.6, cli-spec 7.1). It calls onAdmitted once the
// first session is admitted and reports whether at least one session started.
func runNewCount(cmd *cobra.Command, eng *engine.Engine, prep *engine.PreparedSessionStart, o newOpts, obs engine.Observer, onAdmitted func()) (bool, error) {
	h := prep.Host
	base := o.name
	if base == "" && prep.Resources != nil && prep.Resources.DefaultName != "" {
		base = prep.Resources.DefaultName
	}
	if base == "" {
		base = defaultCountBase(o.dir, o.agent)
	}
	ctx := cmd.Context()
	results := make([]newCountResult, 0, min(max(o.count, 0), maxNewCount))
	started := 0
	var firstErr, cancelErr error
	for i := 1; i <= o.count; i++ {
		if stopped(ctx) {
			cancelErr = prompts(cmd).cancelOf(ctx.Err())
			break
		}
		sessName := fmt.Sprintf("%s-%d", base, i)
		s, err := startOneCountSession(cmd, eng, prep, sessName, obs)
		if err != nil {
			if stopped(ctx) || isCancel(err) {
				cancelErr = prompts(cmd).cancelOf(err)
				break
			}
			err = adjustNewCountNoRoomHint(err, o.count, started, prep.Args.Wall == api.LevelMicroVM)
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, newCountResult{name: sessName, err: err})
			continue
		}
		if started == 0 && onAdmitted != nil {
			onAdmitted()
		}
		started++
		results = append(results, newCountResult{name: sessName, host: h.Name, session: s})
	}
	if cancelErr != nil {
		if started == 0 && len(results) == 0 {
			return false, cancelErr
		}
		if started > 0 || len(results) > 0 {
			if rerr := reportNewCountResults(cmd, results, h.Name, firstErr, o.asJSON); rerr != nil {
				var se silentError
				if !errors.As(rerr, &se) {
					return started > 0, rerr
				}
			}
		}
		return started > 0, cancelErr
	}
	if started == 0 && firstErr != nil {
		return false, firstErr
	}
	return true, reportNewCountResults(cmd, results, h.Name, firstErr, o.asJSON)
}
