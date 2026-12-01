package engine

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func (e *Engine) purgeRootStep(ctx context.Context, h client.Host, req RemoveHostRequest, getTransport func() (client.Transport, error), res *RemoveHostResult, obs Observer) error {
	rs, ok, err := e.store.LoadRootSteps(h.Name)
	if err != nil {
		return &Error{
			Code:    "root_steps_unreadable",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("could not read recorded root steps for %s: %v", h.Name, err),
			Try:     Try{Text: fmt.Sprintf("Inspect or remove the host state for %s, then retry `%s host rm %s --purge`.", h.Name, brand.Name, client.ShellQuote(h.Name))},
			Err:     err,
		}
	}
	if !ok {
		return nil
	}
	script := client.RootUndoScript(rs)
	if script == "" {
		return nil
	}
	untrusted := !h.Trusted || client.IsSharedHost(h)
	mode, err := resolvePurgeRootStepMode(ctx, h, rs, script, req.RootStep, untrusted, req.Interactive, obs)
	if err != nil {
		return err
	}
	res.RootStep = mode
	switch mode {
	case "skip":
		obs.Step(Step{
			ID:      "host.rm.purge.root_step",
			State:   StepSkipped,
			Message: fmt.Sprintf("Skipped root undo on %s. Its root changes stay in place.", h.Name),
		})
		return nil
	case "print":
		path, err := writePurgeRootUndoFile(req.ScriptDir, h.Name, script, obs)
		if err == nil {
			res.RootStepScript = path
		}
		return err
	case "run":
		return runPurgeRootUndo(ctx, h, script, untrusted, req.Interactive, getTransport, obs)
	default:
		return nil
	}
}

func resolvePurgeRootStepMode(ctx context.Context, h client.Host, rs client.RootStepRecord, script, rawMode string, untrusted, interactive bool, obs Observer) (string, error) {
	if mode := strings.ToLower(strings.TrimSpace(rawMode)); mode != "" {
		return mode, nil
	}
	if untrusted {
		return "print", nil
	}
	q := client.ShellQuote(h.Name)
	if !interactive {
		ans, err := obs.Ask(ctx, Question{
			Prompt:  PromptHostRmRootStep,
			Need:    "how to undo recorded root steps on " + h.Name,
			Choices: []string{"run", "print", "skip"},
			Retry:   Try{Action: "host rm", Args: []string{q, "--purge", "--root-step", "run"}},
		})
		if err != nil {
			return "", err
		}
		return rootStepChoiceFromAnswer(ans), nil
	}
	sha := client.ScriptSHA256(script)
	obs.Step(Step{
		ID:      "host.rm.purge.root_step.preview",
		State:   StepRunning,
		Message: fmt.Sprintf("\nRecorded root steps on %s (%s), undo SHA-256 %s:\n%s", h.Name, strings.Join(rs.Steps, ", "), sha[:12], script),
	})
	ans, err := obs.Ask(ctx, Question{
		Prompt: PromptHostRmRootStepRun,
		Text:   "Run this root undo script with sudo on " + h.Name + "?",
		Need:   "a yes to run the root undo step on " + h.Name,
		Retry:  Try{Action: "host rm", Args: []string{q, "--purge", "--root-step", "run"}},
	})
	if err != nil {
		return "", err
	}
	return rootStepChoiceFromAnswer(ans), nil
}

func rootStepChoiceFromAnswer(ans Answer) string {
	if v := strings.ToLower(strings.TrimSpace(ans.Text)); v == "run" || v == "print" || v == "skip" {
		return v
	}
	if ans.Confirmed {
		return "run"
	}
	return "print"
}

func writePurgeRootUndoFile(dir, hostName, script string, obs Observer) (string, error) {
	if strings.TrimSpace(dir) == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			dir = os.TempDir()
		}
	}
	path, sha, err := client.WriteRootUndoScript(dir, hostName, script)
	if err != nil {
		return "", FromError(err)
	}
	obs.Step(Step{
		ID:      "host.rm.purge.root_step.printed",
		State:   StepDone,
		Message: fmt.Sprintf("Wrote root undo script to %s (SHA-256 %s).\n  Run on %s: sudo sh %s", path, sha[:12], hostName, client.ShellQuote(path)),
		Detail:  map[string]any{"path": path, "sha256": sha},
	})
	return path, nil
}

func runPurgeRootUndo(ctx context.Context, h client.Host, script string, untrusted, interactive bool, getTransport func() (client.Transport, error), obs Observer) error {
	if untrusted {
		if !interactive {
			return &Error{
				Code:    "root_step_refused",
				Kind:    client.KindRefused,
				Message: h.Name + " is untrusted, so its owner runs the root step",
				Try:     Try{Action: "host rm", Args: []string{client.ShellQuote(h.Name), "--purge", "--root-step", "print"}},
			}
		}
		ans, err := obs.Ask(ctx, Question{
			Prompt: PromptHostRmRootStepConfirm,
			Text:   fmt.Sprintf("%s is untrusted. Type %s to run the root undo script with sudo, or press Enter to keep it:", h.Name, h.Name),
			Need:   "the typed host name to run the root undo script on " + h.Name,
			Target: h.Name,
			Retry:  Try{Action: "host rm", Args: []string{client.ShellQuote(h.Name), "--purge", "--root-step", "print"}},
		})
		if err != nil {
			return err
		}
		if !ans.Confirmed {
			return cancelledError(context.Canceled)
		}
	}
	t, err := getTransport()
	if err != nil {
		return err
	}
	sha := client.ScriptSHA256(script)
	obs.Step(Step{
		ID:      "host.rm.purge.root_step.running",
		State:   StepRunning,
		Message: fmt.Sprintf("Running root undo script on %s (SHA-256 %s)…", h.Name, sha[:12]),
	})
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := client.RunRootScript(rctx, h, t, script, interactive); err != nil {
		return FromError(err)
	}
	obs.Step(Step{
		ID:      "host.rm.purge.root_step.done",
		State:   StepDone,
		Message: fmt.Sprintf("Undid recorded root steps on %s.", h.Name),
	})
	return nil
}

func (e *Engine) runPurgeLoginsStep(ctx context.Context, prev client.Host, req RemoveHostRequest, rec *client.RemovalRecord, helperGone bool, getTransport func() (client.Transport, error), res *RemoveHostResult, obs Observer) error {
	if rec.PurgeLoginsDone {
		return nil
	}
	loginFiles := rec.PurgeLoginFiles
	if helperGone && len(loginFiles) == 0 {
		if t, err := getTransport(); err == nil {
			lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			probed, perr := client.ProbeAgentLoginFiles(lctx, t)
			cancel()
			if perr == nil {
				loginFiles = probed
			}
		}
	}
	if err := purgeAgentLogins(ctx, prev, loginFiles, req.DeleteLogins, req.Interactive, getTransport, res, obs); err != nil {
		return err
	}
	rec.PurgeLoginsDone = true
	rec.UpdatedAt = e.Now().UTC()
	_ = e.store.SaveRemovalRecord(*rec)
	return nil
}

func purgeAgentLogins(ctx context.Context, h client.Host, rawFiles []string, deleteFlag, interactive bool, getTransport func() (client.Transport, error), res *RemoveHostResult, obs Observer) error {
	files := filterAllowedLoginFiles(rawFiles)
	if len(files) == 0 {
		return nil
	}
	res.LoginFiles = slices.Clone(files)
	obs.Step(Step{
		ID:      "host.rm.purge.logins.found",
		State:   StepRunning,
		Message: fmt.Sprintf("Agent logins on %s: %s", h.Name, strings.Join(files, ", ")),
		Detail:  map[string]any{"files": files},
	})
	doDelete := deleteFlag
	if !doDelete {
		if !interactive {
			obs.Step(Step{
				ID:      "host.rm.purge.logins.kept",
				State:   StepSkipped,
				Message: fmt.Sprintf("Input is off, so agent logins stay on %s. Pass --delete-logins to remove them.", h.Name),
			})
			return nil
		}
		if client.IsSharedHost(h) {
			obs.Step(Step{
				ID:      "host.rm.purge.logins.shared",
				State:   StepWarn,
				Message: h.Name + " is shared, so its owner can read these logins.",
			})
		}
		ans, err := obs.Ask(ctx, Question{
			Prompt: PromptHostRmDeleteLogins,
			Text:   fmt.Sprintf("Delete these logins on %s?", h.Name),
			Need:   "a yes to delete agent logins on " + h.Name,
			Retry:  Try{Action: "host rm", Args: []string{client.ShellQuote(h.Name), "--purge", "--delete-logins"}},
		})
		if err != nil {
			return err
		}
		doDelete = ans.Confirmed
	}
	if !doDelete {
		obs.Step(Step{
			ID:      "host.rm.purge.logins.kept",
			State:   StepSkipped,
			Message: fmt.Sprintf("Kept agent logins on %s.", h.Name),
		})
		return nil
	}
	t, err := getTransport()
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.DeleteAgentLoginFiles(dctx, t, files); err != nil {
		return &Error{
			Code:    "purge_logins_failed",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("could not delete agent logins on %s: %v", h.Name, err),
			Try:     Try{Text: fmt.Sprintf("Remove %s on %s yourself, then run `%s host rm %s --purge` again.", strings.Join(files, ", "), h.Name, brand.Name, client.ShellQuote(h.Name))},
			Err:     err,
		}
	}
	res.DeletedLogins = true
	obs.Step(Step{
		ID:      "host.rm.purge.logins.deleted",
		State:   StepDone,
		Message: fmt.Sprintf("Deleted agent logins on %s: %s.", h.Name, strings.Join(files, ", ")),
	})
	return nil
}

func filterAllowedLoginFiles(rawFiles []string) []string {
	if len(rawFiles) == 0 {
		return nil
	}
	files, err := client.ValidateAgentLoginFiles(rawFiles)
	if err == nil {
		return files
	}
	// Ignore unrecognised entries from a remote host rather than failing or deleting them.
	allowed := map[string]bool{}
	for _, a := range client.AllowedAgentLoginFiles() {
		allowed[a] = true
	}
	var safe []string
	for _, f := range rawFiles {
		if allowed[f] {
			safe = append(safe, f)
		}
	}
	return safe
}

func (e *Engine) purgeBaselineCheck(ctx context.Context, h client.Host, getTransport func() (client.Transport, error), res *RemoveHostResult, obs Observer) {
	before, ok, err := e.store.LoadBaseline(h.Name)
	if err != nil || !ok {
		return
	}
	t, err := getTransport()
	if err != nil {
		res.BaselineError = err.Error()
		obs.Step(Step{
			ID:      "host.rm.purge.baseline",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not check home changes on %s: %v.", h.Name, err),
		})
		return
	}
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	after, err := client.CaptureBaseline(bctx, t)
	if err != nil {
		res.BaselineError = err.Error()
		obs.Step(Step{
			ID:      "host.rm.purge.baseline",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not check home changes on %s: %v.", h.Name, err),
		})
		return
	}
	changed := client.DiffBaseline(before, after, nil)
	if len(changed) > 0 {
		res.BaselineChanged = slices.Clone(changed)
		obs.Step(Step{
			ID:      "host.rm.purge.baseline",
			State:   StepWarn,
			Message: fmt.Sprintf("Changed since you added %s: %s.", h.Name, strings.Join(changed, ", ")),
		})
		return
	}
	obs.Step(Step{
		ID:      "host.rm.purge.baseline",
		State:   StepDone,
		Message: fmt.Sprintf("No unexplained changes in startup files, systemd user units or crontab since you added %s.", h.Name),
	})
}
