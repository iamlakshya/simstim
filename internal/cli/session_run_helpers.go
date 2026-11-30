package cli

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func defaultCountBase(dir, agent string) string {
	d := strings.TrimSpace(dir)
	if d != "" && d != "~" && d != "." && d != "/" {
		base := path.Base(strings.ReplaceAll(d, "\\", "/"))
		if base != "" && base != "." && base != "/" && client.CheckSessionName(base) == nil {
			return base
		}
	}
	if agent != "" && client.CheckSessionName(agent) == nil {
		return agent
	}
	return "session"
}

func joinShellCommand(argv []string) string {
	quoted := make([]string, len(argv))
	for i, w := range argv {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " ")
}

func reportErrorJSON(err error, cmd *cobra.Command) errorJSON {
	r := describe(err, cmd)
	code := exitCode(r.kind)
	var data json.RawMessage
	if json.Valid(r.data) {
		data = r.data
	}
	return errorJSON{
		Code:        r.code,
		Kind:        r.kind.String(),
		Message:     r.msg,
		Try:         r.try,
		Exit:        code,
		Suggestions: r.suggestions,
		Data:        data,
	}
}

// adjustNewCountNoRoomHint applies the shared no_room Try: hint rules to a
// `new --count` failure: when at least one session in the batch already
// started, fewer copies is the fix; when zero sessions fit, fewer copies alone
// cannot help, so suggest `--memory <what fits>` or stopping a session.
func adjustNewCountNoRoomHint(err error, count, started int, microVM bool) error {
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != api.CodeNoRoom {
		return err
	}
	avail, needed, isVM, hasAvail := extractNoRoomRoom(err, ue.Data, microVM)
	if started > 0 && count > 1 {
		cp := *ue
		cp.Hint = api.NoRoomHint(api.NoRoomHintOptions{
			Verb:    "new",
			Count:   count,
			Started: started,
			Avail:   avail,
			Needed:  needed,
			MicroVM: isVM,
		})
		return &cp
	}
	if !hasAvail {
		if strings.Contains(strings.ToLower(ue.Hint), "fewer copies") {
			cp := *ue
			cp.Hint = api.NoRoomHint(api.NoRoomHintOptions{
				Verb:    "new",
				Count:   count,
				Started: 0,
				Avail:   0,
				MicroVM: isVM,
			})
			return &cp
		}
		return err
	}
	cp := *ue
	cp.Hint = api.NoRoomHint(api.NoRoomHintOptions{
		Verb:    "new",
		Count:   count,
		Started: 0,
		Avail:   avail,
		Needed:  needed,
		MicroVM: isVM,
	})
	return &cp
}

func extractNoRoomRoom(err error, data json.RawMessage, defaultMicroVM bool) (avail, needed int64, microVM, hasAvail bool) {
	if len(data) > 0 {
		var raw struct {
			Avail   *int64         `json:"avail"`
			Needed  int64          `json:"needed"`
			MicroVM *bool          `json:"microvm"`
			Facts   *api.HostFacts `json:"facts"`
		}
		if json.Unmarshal(data, &raw) == nil {
			isVM := defaultMicroVM
			if raw.MicroVM != nil {
				isVM = *raw.MicroVM
			}
			if raw.Avail != nil {
				return *raw.Avail, raw.Needed, isVM, true
			}
			if raw.Facts != nil {
				return raw.Facts.Room, raw.Needed, isVM || raw.Facts.Level == api.LevelMicroVM, true
			}
		}
	}
	if f, ok := client.ParseNoRoomFacts(err); ok {
		return f.Room, 0, defaultMicroVM || f.Level == api.LevelMicroVM, true
	}
	return 0, 0, defaultMicroVM, false
}

// runNewNonTTYExec starts a session without attaching when `new ... -- <cmd>`
// runs without a terminal (such as in CI), executes userArgv through the
// session's exec stream, cleans up if rm is set, and exits with the command's
// exit code (isolation spec 17.6).
func runNewNonTTYExec(cmd *cobra.Command, eng *engine.Engine, prep *engine.PreparedSessionStart, userArgv []string, rm bool, obs engine.Observer) error {
	started, err := eng.StartPreparedSession(cmd.Context(), prep, func(a *client.NewArgs) {
		a.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
		a.RemoveOnExit = false
		a.RemoveWaitAttach = false
	}, obs)
	if err != nil {
		return err
	}
	h, s := started.Host, started.Session
	prep.Close()

	ios := ioOf(cmd)
	code, execErr := client.RunSessionExec(cmd.Context(), h, s, joinShellCommand(userArgv), ios.In, ios.Out, ios.ErrOut)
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
		conn.Close()
		if h.IsSessionMachine() {
			return destroySessionMachine(fctx, cmd, h)
		}
		return nil
	}
	if res.Message != "" {
		say(cmd, "%s.\n", shown(res.Message))
	}
	return nil
}
