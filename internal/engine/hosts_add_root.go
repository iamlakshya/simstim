package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// ParseAddRootStepFlag parses --root-step for host add.
func ParseAddRootStepFlag(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "run", "print", "skip":
		return mode, nil
	default:
		return "", &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--root-step must be run, print or skip, not %q", raw),
			Try:     Try{Text: "Pass --root-step run, --root-step print or --root-step skip."},
		}
	}
}

// RecordRootStep records a host's applied root steps under e's Store.
func (e *Engine) RecordRootStep(rec client.RootStepRecord) error {
	return e.store.RecordRootSteps(rec)
}

// WriteRootStepScript writes a reviewable root-step shell script into dir
// (falling back to the current directory or temp dir) and returns its path and
// SHA-256 hex digest.
func (e *Engine) WriteRootStepScript(dir, hostName, script string) (path, sha string, err error) {
	if strings.TrimSpace(dir) == "" {
		var werr error
		dir, werr = os.Getwd()
		if werr != nil {
			dir = os.TempDir()
		}
	}
	return client.WriteRootStepScript(dir, hostName, script)
}

// RefreshSSHMaster stops any cached SSH ControlMaster for h under e's Store so
// the next connection picks up new helper or group-membership state.
func (e *Engine) RefreshSSHMaster(ctx context.Context, h client.Host) {
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return
	}
	client.NewSSH(e.clientCtx(ctx), h, false).StopMaster(ctx)
}

func (e *Engine) handleAddRootStep(ctx context.Context, s client.Transport, conn **client.Conn, h *client.Host, p api.CapProbe, plan client.RootStepPlan, req AddHostRequest, obs Observer) (bool, string, string, error) {
	untrusted := !h.Trusted || client.IsSharedHost(*h)
	mode, shown, err := e.resolveAddRootStepMode(ctx, h, p, plan, req, untrusted, obs)
	if err != nil {
		return false, "", "", err
	}
	switch mode {
	case "skip":
		obs.Step(Step{
			ID:      "host.root_step.skip",
			State:   StepSkipped,
			Message: fmt.Sprintf("Skipped root step on %s; keeping level %s.", h.Name, plan.NowLevel),
			Detail:  map[string]any{"host": h.Name, "level": plan.NowLevel},
		})
		return false, "skip", "", nil
	case "print":
		path, sha, err := e.WriteRootStepScript(req.ScriptDir, h.Name, plan.Script)
		if err != nil {
			return false, "print", "", err
		}
		obs.Step(Step{
			ID:     "host.root_step.print",
			State:  StepDone,
			Detail: map[string]any{"host": h.Name, "path": path, "sha256": sha},
		})
		return false, "print", path, nil
	case "run":
		applied, err := e.runAddRootStep(ctx, s, conn, h, p, plan, req, untrusted, shown, obs)
		if !applied && err == nil {
			return false, "skip", "", nil
		}
		return applied, "run", "", err
	default:
		return false, "", "", nil
	}
}

func (e *Engine) resolveAddRootStepMode(ctx context.Context, h *client.Host, p api.CapProbe, plan client.RootStepPlan, req AddHostRequest, untrusted bool, obs Observer) (mode string, shown bool, err error) {
	if req.RootStepMode != "" {
		return req.RootStepMode, false, nil
	}
	if untrusted || !p.Sudo || p.Started > 0 || req.InstallYes || !req.Interactive {
		return "print", false, nil
	}
	obs.Step(Step{
		ID:     "host.root_step.plan",
		State:  StepRunning,
		Detail: map[string]any{"host": h.Name, "plan": plan},
	})
	ans, err := obs.Ask(ctx, Question{
		Prompt:  MustPrompt(PromptIDAddRootStep),
		Text:    fmt.Sprintf("Run it now with sudo on %s? You type your password into sudo, not into %s. [y/N/p=print] ", h.Name, brand.Name),
		Need:    "how to handle optional root steps on " + h.Name,
		Choices: []string{"skip", "run", "print"},
		Retry:   Try{Text: RootStepPrintHint(h.Name, req)},
		Detail:  map[string]any{"host": h.Name, "plan": plan},
	})
	if err != nil {
		return "", true, err
	}
	choice := strings.ToLower(strings.TrimSpace(ans.Text))
	if choice == "" {
		if ans.Confirmed {
			choice = "run"
		} else {
			choice = "skip"
		}
	}
	return choice, true, nil
}

func rootStepHintCmd(req AddHostRequest) string {
	if strings.TrimSpace(req.CommandName) != "" {
		return req.CommandName
	}
	return "host add"
}

// RootStepPrintHint returns the suggested `--root-step print` command line for
// hostName under req.
func RootStepPrintHint(hostName string, req AddHostRequest) string {
	extra := ""
	if req.SeparateAccounts {
		extra = " --separate-accounts"
	}
	return fmt.Sprintf("%s %s %s%s --root-step print", brand.Name, rootStepHintCmd(req), safeHostHintArg(hostName), extra)
}

func (e *Engine) runAddRootStep(ctx context.Context, s client.Transport, conn **client.Conn, h *client.Host, p api.CapProbe, plan client.RootStepPlan, req AddHostRequest, untrusted, shown bool, obs Observer) (bool, error) {
	printHint := RootStepPrintHint(h.Name, req)
	if untrusted && !h.IsSessionMachine() {
		ok, err := ConfirmUntrustedRootStep(ctx, h, printHint, req.Interactive, req.InstallYes, plan, &shown, obs)
		if err != nil || !ok {
			return false, err
		}
	}
	if !p.Sudo {
		return false, &Error{
			Code:    "no_sudo",
			Kind:    client.KindFailed,
			Message: h.Name + " has no sudo for the root step",
			Try:     Try{Text: printHint},
		}
	}
	interactive := req.Interactive && !req.InstallYes
	if !interactive && !p.SudoPasswordless {
		return false, &Error{
			Code:    "sudo_password_required",
			Kind:    client.KindFailed,
			Message: h.Name + " needs a sudo password, so non-interactive --root-step run cannot run it",
			Try:     Try{Text: printHint},
		}
	}
	if !shown {
		obs.Step(Step{
			ID:     "host.root_step.plan",
			State:  StepRunning,
			Detail: map[string]any{"host": h.Name, "plan": plan},
		})
	}
	obs.Step(Step{
		ID:     "host.root_step.run",
		State:  StepRunning,
		Detail: map[string]any{"host": h.Name, "sha256": plan.ScriptSHA256},
	})
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
	rerr := client.RunRootApplyScriptWithHint(rctx, *h, s, plan, interactive, printHint)
	rcancel()
	if rerr != nil {
		return false, rerr
	}
	obs.Step(Step{
		ID:     "host.root_step.applied",
		State:  StepDone,
		Detail: map[string]any{"host": h.Name, "plan": plan},
	})
	if plan.NeedsReboot {
		return true, nil
	}
	redialCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	e.RefreshSSHMaster(redialCtx, *h)
	if fresh, derr := client.Dial(redialCtx, *h, interactive); derr == nil {
		(*conn).Close()
		*conn = fresh
	} else {
		obs.Step(Step{
			ID:      "host.root_step.redial",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not reconnect to %s after root step (%v); continuing on the existing connection.", h.Name, derr),
			Detail:  map[string]any{"host": h.Name, "error": derr.Error()},
		})
	}
	return true, nil
}

// ConfirmUntrustedRootStep enforces that running root steps on an untrusted or
// shared host requires interactive typed-name confirmation (refusing under
// non-interactive runs or --yes).
func ConfirmUntrustedRootStep(ctx context.Context, h *client.Host, printHint string, interactive, installYes bool, plan client.RootStepPlan, shown *bool, obs Observer) (bool, error) {
	obs = SafeObserver(obs)
	hostName := h.Name
	shared := client.IsSharedHost(*h)
	if !interactive || installYes {
		msg := hostName + " is untrusted, so its owner runs the root step"
		if shared {
			msg = hostName + " is a shared host, so its owner runs the root step"
		}
		return false, &Error{
			Code:    "root_step_refused",
			Kind:    client.KindRefused,
			Message: msg,
			Try:     Try{Text: printHint},
		}
	}
	if !*shown {
		obs.Step(Step{
			ID:     "host.root_step.plan",
			State:  StepRunning,
			Detail: map[string]any{"host": hostName, "plan": plan},
		})
		*shown = true
	}
	prompt := fmt.Sprintf("%s is untrusted. Type %s to run the root step with sudo, or press Enter to skip it:", hostName, hostName)
	if shared {
		prompt = fmt.Sprintf("%s is a shared host. Type %s to run the root step with sudo, or press Enter to skip it:", hostName, hostName)
	}
	ans, err := obs.Ask(ctx, Question{
		Prompt: MustPrompt(PromptIDAddRootStepConfirm),
		Text:   prompt,
		Need:   "the typed host name to run the root step on " + hostName,
		Target: hostName,
		Retry:  Try{Text: printHint},
		Detail: map[string]any{"host": hostName, "plan": plan},
	})
	if err != nil {
		return false, err
	}
	if !ans.Confirmed {
		obs.Step(Step{
			ID:      "host.root_step.skip",
			State:   StepSkipped,
			Message: fmt.Sprintf("Skipped root step on %s; keeping level %s.", hostName, plan.NowLevel),
			Detail:  map[string]any{"host": hostName, "level": plan.NowLevel},
		})
		return false, nil
	}
	return true, nil
}

func captureBaselineWarning(hostName string, err error) string {
	return fmt.Sprintf("Could not capture home baseline on %s: %v.", hostName, err)
}

func captureAddBaseline(ctx context.Context, s client.Transport, hostName string) (client.HostBaseline, bool, string) {
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, err := client.CaptureBaseline(bctx, s)
	if err != nil {
		return client.HostBaseline{}, false, captureBaselineWarning(hostName, err)
	}
	return b, true, ""
}

func captureAddBaselineWithWarn(ctx context.Context, s client.Transport, hostName string, obs Observer) (client.HostBaseline, bool) {
	b, ok, warn := captureAddBaseline(ctx, s, hostName)
	if !ok {
		obs.Step(Step{
			ID:      "host.baseline.capture",
			State:   StepWarn,
			Message: warn,
			Detail:  map[string]any{"host": hostName, "error": warn},
		})
	}
	return b, ok
}

// CaptureHostBaseline captures a host's home-directory baseline before first
// setup, using the same timeout and Store transport wiring as Engine.AddHost,
// returning a non-empty warning when baseline capture fails. Shared by the
// launcher's add-host wizard.
func (e *Engine) CaptureHostBaseline(ctx context.Context, h client.Host) (client.HostBaseline, bool, string) {
	cctx := e.clientCtx(ctx)
	t, err := client.HostTransport(cctx, h, false)
	if err != nil {
		return client.HostBaseline{}, false, captureBaselineWarning(h.Name, err)
	}
	return captureAddBaseline(cctx, t, h.Name)
}

// InstallHostHelperWithBaseline captures the pre-install home baseline and
// installs the embedded host helper binary on h using e's Store, matching
// Engine.AddHost's install sequence and surfacing any baseline capture warning.
func (e *Engine) InstallHostHelperWithBaseline(ctx context.Context, h client.Host, p client.Platform) (client.HostBaseline, bool, string, error) {
	cctx := e.clientCtx(ctx)
	t, err := client.HostTransport(cctx, h, false)
	if err != nil {
		return client.HostBaseline{}, false, "", err
	}
	baseline, hasBaseline, warn := captureAddBaseline(cctx, t, h.Name)
	if err := client.Install(cctx, t, p); err != nil {
		return client.HostBaseline{}, false, warn, err
	}
	return baseline, hasBaseline, warn, nil
}

// SaveHostBaseline persists a captured home-directory baseline for host name
// under e's Store.
func (e *Engine) SaveHostBaseline(name string, baseline client.HostBaseline) error {
	return e.store.SaveBaseline(name, baseline)
}

func (e *Engine) cleanupCreatedPinOnFailure(ctx context.Context, hostName string, obs Observer, origErr error) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	perr := e.store.RemovePin(rctx, hostName)
	if perr == nil {
		return origErr
	}
	pe := FromError(perr)
	hint := pe.Try.FormatCLI()
	if hint == "" {
		if p, err := e.store.PinPath(hostName); err == nil {
			hint = fmt.Sprintf("Remove %s and try again.", e.store.AbbrevPath(p))
		} else {
			hint = "Remove the leftover host key pin file and try again."
		}
	}
	obs.Step(Step{
		ID:      "host.pin.cleanup",
		State:   StepWarn,
		Message: fmt.Sprintf("Could not remove temporary host key pin for %s: %s. Try: %s", hostName, pe.Message, hint),
		Detail:  map[string]any{"host": hostName, "error": pe.Message, "hint": hint},
	})
	if origErr == nil {
		return pe
	}
	primary := FromError(origErr)
	msg := strings.TrimRight(strings.TrimSpace(primary.Message), ".")
	cleanupNote := fmt.Sprintf("Temporary host key pin for %s could not be removed (%s)", hostName, pe.Message)
	if msg == "" {
		msg = cleanupNote
	} else {
		msg = msg + ". " + cleanupNote
	}
	try := primary.Try
	if try.FormatCLI() == "" {
		try = Try{Text: hint}
	}
	return &Error{
		Code:        primary.Code,
		Kind:        primary.Kind,
		Message:     msg,
		Try:         try,
		Suggestions: primary.Suggestions,
		Data:        primary.Data,
		Err:         errors.Join(origErr, perr),
	}
}

func formatPinStepMessage(pin client.PinResult) string {
	switch pin.Source {
	case client.PinOnFirstUse:
		return fmt.Sprintf("host key %s pinned on first use. Check it on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", pin.Fingerprint)
	case client.PinExisting:
		return fmt.Sprintf("host key %s already pinned", pin.Fingerprint)
	default:
		return fmt.Sprintf("host key %s pinned (%s)", pin.Fingerprint, pin.Source)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
