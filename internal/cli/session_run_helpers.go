package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/schema"
)

type newCountResult struct {
	name    string
	host    string
	session *client.Session
	err     error
}

// reportNewCountResults formats JSON or text results for `new --count` across
// single-host, `new auto`, and `new --machine`, always populating V on error
// items and returning the exit code of the first failure when any item failed.
func reportNewCountResults(cmd *cobra.Command, results []newCountResult, fixedHost string, firstErr error, asJSON bool) error {
	if asJSON {
		out := make([]any, 0, len(results))
		for _, r := range results {
			if r.err != nil {
				out = append(out, countErrorItem{V: schema.Version, Name: r.name, Error: reportErrorJSON(r.err, cmd)})
				continue
			}
			out = append(out, sessionObject(r.host, *r.session))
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
			if fixedHost != "" {
				errPrintf(cmd, "Failed %s on %s: %s.\n", shown(r.name), shown(fixedHost), shown(describe(r.err, cmd).msg))
			} else {
				errPrintf(cmd, "Failed %s: %s.\n", shown(r.name), shown(describe(r.err, cmd).msg))
			}
			continue
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(r.host), shown(r.session.ID), shown(r.session.Name), shown(r.session.Agent))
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

var nonTTYExecPlaceholderArgv = []string{"/bin/sh", "-c", "exec sleep 86400"}

func applyNonTTYExecPlaceholderReq(req *engine.StartSessionRequest) {
	req.Argv = append([]string(nil), nonTTYExecPlaceholderArgv...)
	req.RemoveOnExit = false
	req.RemoveWaitAttach = false
}

func applyNonTTYExecPlaceholderArgs(a *client.NewArgs) {
	a.Argv = append([]string(nil), nonTTYExecPlaceholderArgv...)
	a.RemoveOnExit = false
	a.RemoveWaitAttach = false
}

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
		quoted[i] = client.ShellQuote(w)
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
		cp.Hint = sandbox.NoRoomHint(sandbox.NoRoomHintOptions{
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
			cp.Hint = sandbox.NoRoomHint(sandbox.NoRoomHintOptions{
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
	cp.Hint = sandbox.NoRoomHint(sandbox.NoRoomHintOptions{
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
	if avail, needed, microVM, hasAvail = extractNoRoomRoomJSON(data, defaultMicroVM); hasAvail {
		return avail, needed, microVM, true
	}
	if f, ok := client.ParseNoRoomFacts(err); ok {
		return f.Room, 0, defaultMicroVM || f.Level == api.LevelMicroVM, true
	}
	return 0, 0, defaultMicroVM, false
}

func extractNoRoomRoomJSON(data json.RawMessage, defaultMicroVM bool) (avail, needed int64, microVM, hasAvail bool) {
	if len(data) == 0 {
		return 0, 0, defaultMicroVM, false
	}
	var raw struct {
		Avail   *int64         `json:"avail"`
		Needed  int64          `json:"needed"`
		MicroVM *bool          `json:"microvm"`
		Facts   *api.HostFacts `json:"facts"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return 0, 0, defaultMicroVM, false
	}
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
	return 0, 0, isVM, false
}

type nonTTYExecRunner func(ctx context.Context, h client.Host, s *client.Session, command string, stdin io.Reader, stdout, stderr io.Writer) (int, error)

type nonTTYExecCleaner func(cmd *cobra.Command, h client.Host, id string) error

// finishNewNonTTYExec executes userArgv inside an admitted placeholder session
// when `new ... -- <cmd>` runs without a terminal (such as in CI), cleans up
// if rm is set, and exits with the command's exit code (isolation spec 17.6).
func finishNewNonTTYExec(cmd *cobra.Command, h client.Host, s *client.Session, userArgv []string, rm bool) error {
	clean := stopNonTTYExec
	if rm {
		clean = finishThrowaway
	}
	return finishNewNonTTYExecWith(cmd, h, s, userArgv, rm, client.RunSessionExec, clean)
}

func finishNewNonTTYExecWith(
	cmd *cobra.Command,
	h client.Host,
	s *client.Session,
	userArgv []string,
	rm bool,
	runExec nonTTYExecRunner,
	clean nonTTYExecCleaner,
) error {
	ios := ioOf(cmd)
	code, execErr := runExec(cmd.Context(), h, s, joinShellCommand(userArgv), ios.In, ios.Out, ios.ErrOut)
	cleanErr := clean(cmd, h, s.ID)
	if execErr != nil && cleanErr != nil {
		action := "stop"
		if rm {
			action = "remove"
		}
		errPrintf(cmd, "Warning: could not %s session %s after command failure: %s\n",
			action, shown(h.Name+"/"+s.ID), shown(describe(cleanErr, cmd).msg))
		return errors.Join(execErr, fmt.Errorf("clean up session %s/%s: %w", h.Name, s.ID, cleanErr))
	}
	if execErr != nil {
		return execErr
	}
	if cleanErr != nil {
		return cleanErr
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
		storeOf(cmd).ForgetSession(h.Name, id)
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
