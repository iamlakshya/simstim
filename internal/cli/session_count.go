package cli

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"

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
// items, printing every distinct Try: hint in text mode, and returning the exit
// code of the first failure when any item failed.
func reportNewCountResults(cmd *cobra.Command, results []newCountResult, fixedHost string, firstErr error, asJSON bool) error {
	if asJSON {
		return reportNewCountJSON(cmd, results, firstErr)
	}
	return reportNewCountText(cmd, results, fixedHost, firstErr)
}

func reportNewCountJSON(cmd *cobra.Command, results []newCountResult, firstErr error) error {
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

func reportNewCountText(cmd *cobra.Command, results []newCountResult, fixedHost string, firstErr error) error {
	var seenHints []string
	seenSet := map[string]bool{}
	for _, r := range results {
		if r.err != nil {
			rep := describe(r.err, cmd)
			if fixedHost != "" {
				errPrintf(cmd, "Failed %s on %s: %s.\n", shown(r.name), shown(fixedHost), shown(rep.msg))
			} else {
				errPrintf(cmd, "Failed %s: %s.\n", shown(r.name), shown(rep.msg))
			}
			if rep.try != "" && !seenSet[rep.try] {
				seenSet[rep.try] = true
				seenHints = append(seenHints, rep.try)
			}
			continue
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(r.host), shown(r.session.ID), shown(r.session.Name), shown(r.session.Agent))
	}
	if firstErr == nil {
		return nil
	}
	r := describe(firstErr, cmd)
	if len(seenHints) == 0 && r.try != "" {
		seenHints = []string{r.try}
	}
	for i, hint := range seenHints {
		if i == 0 {
			errPrintf(cmd, "\nTry: %s\n", shown(hint))
		} else {
			errPrintf(cmd, "Try: %s\n", shown(hint))
		}
	}
	return silentError{code: exitCode(r.kind)}
}

func isBatchCancel(err error) bool {
	if err == nil {
		return false
	}
	if isCancel(err) || engine.IsCancelled(err) || errors.Is(err, context.Canceled) {
		return true
	}
	var ue *client.UserError
	return errors.As(err, &ue) && ue.Kind == client.KindCancelled
}

func isPlainCancel(err error) bool {
	if err == nil {
		return false
	}
	var cr *combinedReportError
	var ue *client.UserError
	var ee *engine.Error
	if errors.As(err, &cr) || errors.As(err, &ue) || errors.As(err, &ee) {
		return false
	}
	return isCancel(err) || errors.Is(err, context.Canceled)
}

func preserveBatchCancelError(cmd *cobra.Command, err error) error {
	if err == nil {
		return prompts(cmd).cancel()
	}
	if !isPlainCancel(err) {
		return err
	}
	return prompts(cmd).cancelOf(err)
}

func startedCountChangeLines(results []newCountResult, fixedHost string) []string {
	var lines []string
	for _, r := range results {
		if r.err != nil || r.session == nil {
			continue
		}
		host := r.host
		if host == "" {
			host = fixedHost
		}
		lines = append(lines, "started "+shown(host)+"/"+shown(r.session.ID))
	}
	return lines
}

func finishCancelledCount(cmd *cobra.Command, results []newCountResult, fixedHost string, firstErr, cancelErr error, asJSON bool) error {
	if len(results) > 0 {
		if rerr := reportNewCountResults(cmd, results, fixedHost, firstErr, asJSON); rerr != nil {
			var se silentError
			if !errors.As(rerr, &se) {
				return rerr
			}
		}
		if started := startedCountChangeLines(results, fixedHost); len(started) > 0 && isPlainCancel(cancelErr) {
			cancelErr = cancelled(started...)
		}
	}
	return cancelErr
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
