package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// ForgetHostRequest configures Engine.ForgetHost, which removes a single saved
// host under its per-host lock and cleans up its local state and SSH files
// without touching the remote machine or asking interactive questions.
type ForgetHostRequest struct {
	Host string
	// Op names the caller in the per-host lock file (for example "launcher" or
	// "host rm"). Empty defaults to "host rm".
	Op string
	// LiveSessions optionally supplies already-inspected sessions on the host
	// so RotateSecrets includes secrets bound to live sessions.
	LiveSessions []client.Session
}

// RemoveHostRequest configures Engine.RemoveHost: plain forget, interactive
// created-host forget or destroy, --destroy, --purge, or --purge --destroy.
type RemoveHostRequest struct {
	Host string
	// Op names the caller in the per-host lock file. Empty defaults to "host rm".
	Op string

	Destroy      bool
	Purge        bool
	Force        bool
	Confirm      string
	DeleteLogins bool
	// RootStep chooses how --purge handles recorded root steps: "", "run",
	// "print" or "skip".
	RootStep string
	// Interactive reports whether the caller has an interactive user session
	// (asks whether to delete a created machine without --destroy, allows
	// interactive SSH/sudo prompts, and asks about logins/root steps on purge).
	Interactive bool
	// ViaDestroy marks the deprecated `host destroy` alias so refusal hints
	// and non-interactive needs-answer prompts keep its exact wording.
	ViaDestroy bool
	// ScriptDir is the folder where `--root-step print` writes the root-undo
	// script. Empty falls back to the current working directory or temp folder.
	ScriptDir string
}

// RemoveHostResult is the structured result of Engine.ForgetHost and
// Engine.RemoveHost, carrying everything adapters need to render text, toasts
// or `host rm --json` output without re-reading state.
type RemoveHostResult struct {
	Host            string
	HostEntry       client.Host
	Action          string
	Forgot          bool
	Destroyed       bool
	AlreadyGone     bool
	MachineKept     bool
	Provider        string
	MachineID       string
	Purged          bool
	HelperGone      bool
	RemovedSessions []string
	Removed         []string
	Kept            []string
	Warnings        []string
	RootStep        string
	RootStepScript  string
	LoginFiles      []string
	DeletedLogins   bool
	BaselineChanged []string
	BaselineError   string
	RotateSecrets   []string
}

// ToSchema projects r into the stable wire schema.HostRmResult shape.
func (r RemoveHostResult) ToSchema() schema.HostRmResult {
	return schema.HostRmResult{
		V:               schema.Version,
		Host:            r.Host,
		Action:          r.Action,
		Forgot:          r.Forgot,
		Destroyed:       r.Destroyed,
		AlreadyGone:     r.AlreadyGone,
		MachineKept:     r.MachineKept,
		Provider:        r.Provider,
		MachineID:       r.MachineID,
		Purged:          r.Purged,
		HelperGone:      r.HelperGone,
		RemovedSessions: slices.Clone(r.RemovedSessions),
		Removed:         slices.Clone(r.Removed),
		Kept:            slices.Clone(r.Kept),
		Warnings:        slices.Clone(r.Warnings),
		RootStep:        r.RootStep,
		RootStepScript:  r.RootStepScript,
		LoginFiles:      slices.Clone(r.LoginFiles),
		DeletedLogins:   r.DeletedLogins,
		BaselineChanged: slices.Clone(r.BaselineChanged),
		BaselineError:   r.BaselineError,
		RotateSecrets:   slices.Clone(r.RotateSecrets),
	}
}

// ForgetHost locks req.Host, re-reads it from hosts.toml, forgets that single
// entry, cleans up its local state and SSH files (reporting every cleanup
// error), and returns the structured removal result including secrets to rotate.
func (e *Engine) ForgetHost(ctx context.Context, req ForgetHostRequest, obs Observer) (RemoveHostResult, error) {
	obs = SafeObserver(obs)
	op := strings.TrimSpace(req.Op)
	if op == "" {
		op = "host rm"
	}
	cctx := e.clientCtx(ctx)
	if err := cctx.Err(); err != nil {
		return RemoveHostResult{}, cancelledError(err)
	}
	if _, err := e.findHostForRm(req.Host); err != nil {
		return RemoveHostResult{}, err
	}
	unlock, err := e.store.LockHost(cctx, req.Host, op)
	if err != nil {
		return RemoveHostResult{}, FromError(err)
	}
	defer unlock()
	h, err := e.findHostForRm(req.Host)
	if err != nil {
		return RemoveHostResult{}, err
	}
	return e.forgetLocked(cctx, cloneHost(h), req.LiveSessions, obs)
}

// RemoveHost executes the shared host removal workflow for the CLI, launcher
// and API adapters: flag validation, per-host locking, plain forget, created
// machine inspection/destroy, and `--purge`.
func (e *Engine) RemoveHost(ctx context.Context, req RemoveHostRequest, obs Observer) (RemoveHostResult, error) {
	obs = SafeObserver(obs)
	if err := validateRemoveHostFlags(req); err != nil {
		return RemoveHostResult{}, err
	}
	op := strings.TrimSpace(req.Op)
	if op == "" {
		op = "host rm"
	}
	pre, err := e.findHostForRm(req.Host)
	if err != nil {
		return RemoveHostResult{}, err
	}

	// Plain added host, or non-interactive forget of a created host without
	// --destroy or --purge: go through the single locked ForgetHost path
	// shared with the launcher (decision 0064, 0066).
	if !req.Destroy && !req.Purge && req.Confirm == "" && (pre.Machine == nil || !req.Interactive) {
		return e.ForgetHost(ctx, ForgetHostRequest{Host: req.Host, Op: op}, obs)
	}

	cctx := e.clientCtx(ctx)
	unlock, err := e.store.LockHost(cctx, req.Host, op)
	if err != nil {
		return RemoveHostResult{}, FromError(err)
	}
	defer unlock()

	h, err := e.findHostForRm(req.Host)
	if err != nil {
		return RemoveHostResult{}, err
	}
	prev := cloneHost(h)

	if err := checkRemoveHostMatch(prev, req); err != nil {
		return RemoveHostResult{}, err
	}
	if req.Purge {
		return e.removePurge(cctx, prev, req, obs)
	}
	if !req.Destroy && (h.Machine == nil || !req.Interactive) {
		return e.forgetLocked(cctx, prev, nil, obs)
	}

	lc, err := e.openMachineForHost(cctx, h)
	if err != nil {
		return RemoveHostResult{}, err
	}
	if !req.Destroy {
		return e.removeInteractiveCreated(cctx, prev, lc, obs)
	}
	return e.removeDestroyCreated(cctx, prev, lc, req, obs)
}

func (e *Engine) clientCtx(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	orig := ctx
	ctx = client.WithStore(ctx, e.store)
	return client.WithMachineOpener(ctx, func(h client.Host) (client.Lifecycle, error) {
		lc, err := e.OpenMachine(h)
		if err == nil {
			return lc, nil
		}
		var ee *Error
		if errors.As(err, &ee) && ee.Code == "unknown_provider" {
			return client.OpenMachineContext(orig, h)
		}
		return nil, err
	})
}

func (e *Engine) openMachineForHost(ctx context.Context, h client.Host) (client.Lifecycle, error) {
	lc, err := client.OpenMachineContext(e.clientCtx(ctx), h)
	if err != nil {
		return nil, FromError(err)
	}
	return lc, nil
}

func (e *Engine) findHostForRm(name string) (client.Host, error) {
	h, err := e.store.FindHost(name)
	if err != nil {
		var un *client.UnknownNameError
		if errors.As(err, &un) {
			un.Hint = brand.Name + " host ls"
		}
		return client.Host{}, FromError(err)
	}
	return h, nil
}

func (e *Engine) rotateSecrets(h client.Host, liveSessions []client.Session) ([]string, string) {
	settings, warn := e.LoadSettingsChecked()
	cached := e.store.LoadSessionCache().Sessions[h.Name]
	all := make([]client.Session, 0, len(cached)+len(liveSessions))
	all = append(all, cached...)
	all = append(all, liveSessions...)
	if warn != "" {
		warn = "secret rotation list may be incomplete: " + warn
	}
	return client.RotateSecretsForHost(settings, h, all), warn
}

func recordRotateWarning(res *RemoveHostResult, warn string, obs Observer) {
	if warn == "" {
		return
	}
	if res != nil {
		if slices.Contains(res.Warnings, warn) {
			return
		}
		res.Warnings = append(res.Warnings, warn)
	}
	SafeObserver(obs).Step(Step{
		ID:      "host.rm.rotate_secrets.warning",
		State:   StepWarn,
		Message: warn,
	})
}

func isHostNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	var un *client.UnknownNameError
	if errors.As(err, &un) && un.Code == "host_not_found" {
		return true
	}
	var ue *client.UserError
	return errors.As(err, &ue) && ue.Code == "host_not_found"
}

func validateRemoveHostFlags(req RemoveHostRequest) error {
	q := "<host>"
	if client.ValidHostName(req.Host) {
		q = client.ShellQuote(req.Host)
	}
	if req.Confirm != "" && !req.Destroy && !req.Purge {
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: "--confirm needs --destroy or --purge",
			Try:     Try{Action: "host rm", Args: []string{q, "--destroy", "--confirm", q}},
		}
	}
	if req.Force && !req.Destroy && !req.Purge {
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: "--force needs --destroy or --purge",
			Try:     Try{Action: "host rm", Args: []string{q, "--destroy", "--force"}},
		}
	}
	if req.DeleteLogins && !req.Purge {
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: "--delete-logins needs --purge",
			Try:     Try{Action: "host rm", Args: []string{q, "--purge", "--delete-logins"}},
		}
	}
	if req.RootStep != "" && !req.Purge {
		mode := strings.ToLower(strings.TrimSpace(req.RootStep))
		switch mode {
		case "run", "print", "skip":
		default:
			mode = "print"
		}
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: "--root-step needs --purge",
			Try:     Try{Action: "host rm", Args: []string{q, "--purge", "--root-step", mode}},
		}
	}
	switch strings.ToLower(strings.TrimSpace(req.RootStep)) {
	case "", "run", "print", "skip":
		return nil
	default:
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--root-step %q must be run, print or skip", req.RootStep),
			Try:     Try{Action: "host rm", Args: []string{q, "--purge", "--root-step", "print"}},
		}
	}
}

func checkRemoveHostMatch(h client.Host, req RemoveHostRequest) error {
	if req.Confirm != "" && req.Confirm != h.Name {
		mode := "--destroy"
		if req.Purge {
			mode = "--purge"
		}
		q := safeHostHintArg(h.Name)
		return &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--confirm %q does not match the host name %q", req.Confirm, h.Name),
			Try:     Try{Action: "host rm", Args: []string{q, mode, "--confirm", q}},
		}
	}
	if req.Destroy && h.Machine == nil {
		return &Error{
			Code:    "not_created",
			Kind:    client.KindUsage,
			Message: h.Name + " was not made by host create, so there is no machine to delete",
			Try:     Try{Action: "host rm", Args: []string{safeHostHintArg(h.Name)}},
		}
	}
	return nil
}

func buildForgotResult(h client.Host, rotate []string) RemoveHostResult {
	res := RemoveHostResult{
		Host:          h.Name,
		HostEntry:     h,
		Action:        "forgot",
		Forgot:        true,
		MachineKept:   h.Machine != nil,
		RotateSecrets: slices.Clone(rotate),
	}
	if h.Machine != nil {
		res.Provider = h.Machine.Provider
		res.MachineID = h.Machine.ID
	}
	return res
}

func (e *Engine) forgetLocked(ctx context.Context, h client.Host, liveSessions []client.Session, obs Observer) (RemoveHostResult, error) {
	obs = SafeObserver(obs)
	rotate, rotateWarn := e.rotateSecrets(h, liveSessions)
	res := buildForgotResult(h, rotate)
	recordRotateWarning(&res, rotateWarn, obs)
	if err := e.store.ForgetHostIfUnchanged(ctx, h); err != nil {
		res.Forgot = client.IsCleanupError(err)
		return res, FromError(err)
	}
	obs.Step(Step{
		ID:      "host.rm.forgot",
		State:   StepDone,
		Message: "",
		Detail: map[string]any{
			"host":           res.Host,
			"machine_kept":   res.MachineKept,
			"rotate_secrets": res.RotateSecrets,
		},
	})
	return res, nil
}

func cloneHost(h client.Host) client.Host {
	cp := h
	if h.Labels != nil {
		cp.Labels = maps.Clone(h.Labels)
	}
	if h.Secrets != nil {
		cp.Secrets = slices.Clone(h.Secrets)
	}
	if h.Provider != nil {
		p := *h.Provider
		cp.Provider = &p
	}
	if h.Machine != nil {
		m := *h.Machine
		cp.Machine = &m
	}
	if h.Place != nil {
		pl := *h.Place
		if h.Place.Pool != nil {
			b := *h.Place.Pool
			pl.Pool = &b
		}
		if h.Place.Features != nil {
			pl.Features = slices.Clone(h.Place.Features)
		}
		if h.Place.Mandatory != nil {
			pl.Mandatory = slices.Clone(h.Place.Mandatory)
		}
		cp.Place = &pl
	}
	if h.Prepared != nil {
		pr := *h.Prepared
		cp.Prepared = &pr
	}
	return cp
}

func purgePlural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func workingSessionNames(sessions []client.Session) []string {
	var working []string
	for _, s := range sessions {
		if s.Alive && (s.State == api.StateWorking || s.State == api.StateStarting) {
			working = append(working, api.CleanText(s.Name, 200))
		}
	}
	sort.Strings(working)
	return working
}

func sessionsWorkingError(hostName string, working []string, try Try) *Error {
	return &Error{
		Code:    "sessions_working",
		Kind:    client.KindFailed,
		Message: fmt.Sprintf("%d session(s) on %s are working: %s", len(working), hostName, strings.Join(working, ", ")),
		Try:     try,
	}
}

func cancelledError(cause error) error {
	if cause == nil {
		cause = context.Canceled
	}
	return &Error{
		Code:    "cancelled",
		Kind:    client.KindCancelled,
		Message: "Cancelled. Nothing changed.",
		Try:     Try{Text: "Run the command again when ready."},
		Err:     cause,
	}
}
