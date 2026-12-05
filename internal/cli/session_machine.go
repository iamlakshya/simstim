package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
)

// validateNewMachineFlag checks `--machine <provider>` and its conflicting
// flags before any host lookup or provider call (isolation spec 21.8).
func validateNewMachineFlag(o newOpts, hostArg string) (string, error) {
	prov := strings.ToLower(strings.TrimSpace(o.machine))
	if prov != "e2b" {
		msg := prov + " cannot make a machine for each session. Only e2b can."
		if prov == "" {
			msg = "--machine needs a provider name. Only e2b can make a machine for each session."
		}
		return "", &client.UserError{
			Msg:  msg,
			Hint: brand.Name + " new --machine e2b",
			Code: "machine_provider",
			Kind: client.KindUsage,
		}
	}
	if hostArg != "" {
		return "", &client.UserError{
			Msg:  "--machine cannot be combined with a host argument",
			Hint: brand.Name + " new --machine " + prov,
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if o.in != "" {
		return "", &client.UserError{
			Msg:  "--machine cannot be used with --in",
			Hint: brand.Name + " new --machine " + prov,
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if err := checkNonAutoPlaceFlags(o); err != nil {
		return "", err
	}
	return prov, nil
}

// runNewMachine implements `new --machine <provider>` for one session or
// `--count <n>` independent per-session machines (isolation spec 21.8).
func runNewMachine(cmd *cobra.Command, m parsedNewMode, o newOpts, settings, rawSettings client.Settings) error {
	p, err := findProviderIn(appFrom(cmd), m.machine)
	if err != nil {
		return err
	}
	stub := client.Host{
		Name: "--machine " + m.machine,
		Machine: &client.Machine{
			Provider: m.machine,
			Session:  "pending",
		},
	}
	prepReq, err := buildCLIStartRequest(cmd, stub, settings, rawSettings, m, o, nil, nil)
	if err != nil {
		return err
	}
	prep, err := appFrom(cmd).engine.PrepareStartResourcesForRequest(cmd.Context(), prepReq, sessionObserver(cmd))
	if err != nil {
		return err
	}
	defer prep.Cleanup()

	if m.countMode {
		return runNewMachineCount(cmd, p, m, o, settings, rawSettings, prep)
	}
	sessName := sessionMachineName(o, prep)
	h, s, resolvedArgs, err := createAndStartSessionMachine(cmd, p, m, o, settings, rawSettings, prep, sessName)
	if err != nil {
		return err
	}
	if m.nonTTYExec {
		return finishNewNonTTYExec(cmd, h, s, resolvedArgs, m.userArgv, o.rm)
	}
	return finishNewSingle(cmd, h, s, o)
}

func sessionMachineName(o newOpts, prep *preparedSessionResources) string {
	if s := strings.TrimSpace(o.name); s != "" {
		return s
	}
	if prep != nil && prep.DefaultName != "" {
		return prep.DefaultName
	}
	return defaultCountBase(o.dir, o.agent)
}

func runNewMachineCount(
	cmd *cobra.Command,
	p provider.Provider,
	m parsedNewMode,
	o newOpts,
	settings, rawSettings client.Settings,
	prep *preparedSessionResources,
) error {
	base := sessionMachineName(o, prep)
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
		h, s, _, err := createAndStartSessionMachine(cmd, p, m, o, settings, rawSettings, prep, sessName)
		if err != nil {
			if stopped(ctx) || isBatchCancel(err) {
				cancelErr = preserveBatchCancelError(cmd, err)
				break
			}
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, newCountResult{name: sessName, err: err})
			continue
		}
		started++
		results = append(results, newCountResult{name: sessName, host: h.Name, session: s})
	}
	if cancelErr != nil {
		return finishCancelledCount(cmd, results, "", firstErr, cancelErr, o.asJSON)
	}
	if started == 0 && firstErr != nil {
		return firstErr
	}
	return reportNewCountResults(cmd, results, "", firstErr, o.asJSON)
}

// createAndStartSessionMachine creates one provider machine named m-<sessName>,
// prepares it, and starts one session on it. Any failure or cancel after
// creation destroys the machine and forgets the host (isolation spec 21.8).
func createAndStartSessionMachine(
	cmd *cobra.Command,
	p provider.Provider,
	m parsedNewMode,
	o newOpts,
	settings, rawSettings client.Settings,
	prep *preparedSessionResources,
	sessName string,
) (client.Host, *client.Session, client.NewArgs, error) {
	ctx := cmd.Context()
	if err := client.CheckSessionName(sessName); err != nil {
		return client.Host{}, nil, client.NewArgs{}, err
	}
	hostName := "m-" + sessName
	if !client.ValidHostName(hostName) {
		return client.Host{}, nil, client.NewArgs{}, &client.UserError{
			Msg:  fmt.Sprintf("%q cannot name a session machine host", hostName),
			Hint: "Pass --name with letters, digits, dashes or underscores.",
			Code: "bad_name",
			Kind: client.KindUsage,
		}
	}
	st := storeOf(cmd)
	if _, err := st.FindHost(hostName); err == nil {
		return client.Host{}, nil, client.NewArgs{}, &client.UserError{
			Msg:  "there is already a host called " + hostName,
			Hint: fmt.Sprintf("%s new --machine %s --name <another-name>, or %s host rm %s --destroy", brand.Name, p.Name(), brand.Name, client.ShellQuote(hostName)),
			Code: "host_exists",
		}
	}
	unlock, err := st.LockHost(ctx, hostName, "new --machine")
	if err != nil {
		return client.Host{}, nil, client.NewArgs{}, err
	}
	defer unlock()

	asJSON := o.asJSON || jsonOn(cmd)
	w := ioOf(cmd).ErrOut
	if asJSON {
		w = io.Discard
	}

	fmt.Fprintf(w, "Creating %s with %s…\n", hostName, p.Name())
	start := time.Now()
	untrusted := false
	req := provider.Request{
		Name:         hostName,
		Template:     strings.TrimSpace(settings.Machines.E2B.Template),
		TokenCommand: strings.TrimSpace(settings.Machines.E2B.TokenCommand),
		Session:      sessName,
		Trusted:      &untrusted,
		Interactive:  inputOn(cmd),
		Out:          w,
	}
	h, err := onboard.Create(client.WithStore(ctx, st), p, req)
	if err != nil {
		return client.Host{}, nil, client.NewArgs{}, translateMachineCreateError(p.Name(), err)
	}
	fmt.Fprintf(w, "  ✓ created %s %s in %s\n\n", h.Machine.Provider, h.Machine.ID, time.Since(start).Round(time.Second))

	rollback := func(cause error) (client.Host, *client.Session, client.NewArgs, error) {
		if rerr := rollbackSessionMachine(client.WithStore(ctx, st), cmd, h); rerr != nil {
			return client.Host{}, nil, client.NewArgs{}, newRollbackCleanupError(cmd, h, cause, rerr)
		}
		return client.Host{}, nil, client.NewArgs{}, cause
	}
	if ctx.Err() != nil {
		return rollback(prompts(cmd).cancelOf(ctx.Err()))
	}

	// Step 3: prepare the machine as `host add` does, with root steps in mode
	// `run` without a prompt (spec 21.8 step 3, Q29). When the caller asks for
	// `--wall none --downgrade`, skip the sandbox test boot so a failing
	// template can still run at none with a recorded downgrade from gvisor.
	pr := &prompter{out: w}
	consent := func(string) (bool, error) { return true, nil }
	opts := hostAddOpts{
		noSandbox:    strings.EqualFold(strings.TrimSpace(o.wallLevel), api.LevelNone) && o.downgrade,
		rootStepMode: "run",
		installYes:   true,
		skipAgents:   true,
		lockHeld:     true,
		asJSON:       asJSON,
	}
	_, prepOut, err := connectHostWithOptions(ctx, w, pr, &h, client.PinOptions{AcceptFirstUse: true}, opts, consent, pr.changes())
	if err != nil {
		if isCancel(err) || ctx.Err() != nil {
			return rollback(pr.cancelOf(err))
		}
		return rollback(err)
	}
	if prepOut.bootFailed {
		return rollback(&client.UserError{
			Msg:  "sandbox test boot failed on " + h.Name,
			Hint: fmt.Sprintf("Check your %s template or run %s new --machine %s --wall none --downgrade.", p.Name(), brand.Name, p.Name()),
			Code: "prepare_failed",
			Kind: client.KindFailed,
		})
	}

	// Steps 4-7: resolve wall (shared floor = gvisor), secrets (on_hosts +
	// exposed-only), layers, and start the session through internal/engine.
	oneOpts := o
	oneOpts.name = sessName
	oneMode := m
	oneMode.host = h
	startReq, err := buildCLIStartRequest(cmd, h, settings, rawSettings, oneMode, oneOpts, nil, nil)
	if err != nil {
		return rollback(err)
	}
	startReq.Resources = prep
	startReq.HostLockHeld = true
	if m.nonTTYExec {
		applyNonTTYExecPlaceholderReq(&startReq)
	}
	started, err := appFrom(cmd).engine.StartSession(ctx, startReq, sessionObserver(cmd))
	if err != nil {
		return rollback(rewriteSessionMachineWallError(err, p.Name(), o.wallLevel))
	}
	h, s := started.Host, started.Session
	if h.Machine != nil {
		h.Machine.SessionID = s.ID
		saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer saveCancel()
		if err := st.SaveHost(saveCtx, h); err != nil {
			// Retain an immutable ownership record under the host state dir so
			// later `rm` still recognises s.ID even if the session is renamed.
			msg := fmt.Sprintf("started %s/%s (%s), but could not save its session ID to hosts.toml: %v", h.Name, s.ID, shown(s.Name), err)
			if ownerErr := st.SaveSessionMachineOwner(h.Name, s.ID); ownerErr != nil {
				msg += fmt.Sprintf(" (also could not save fallback owner record: %v)", ownerErr)
			}
			return client.Host{}, nil, client.NewArgs{}, &client.UserError{
				Msg:  msg,
				Hint: fmt.Sprintf("Fix %s, attach with `%s attach %s/%s`, or destroy it with `%s host rm %s --destroy`.", st.AbbrevPath(st.HostsPath()), brand.Name, client.ShellWord(h.Name), client.ShellWord(s.ID), brand.Name, client.ShellWord(h.Name)),
				Code: "machine_save_failed",
				Kind: client.KindFailed,
			}
		}
	}
	return h, s, started.ResolvedArgs, nil
}

func translateMachineCreateError(prov string, err error) error {
	var ue *client.UserError
	if errors.As(err, &ue) && ue.Code == "no_api_key" {
		return &client.UserError{
			Msg:  fmt.Sprintf("No API key for %s: E2B_API_KEY is not set, and the E2B CLI is not logged in.", prov),
			Hint: fmt.Sprintf(`Add [machines.%s] token_command = "<command>" to config.toml.`, prov),
			Code: "machine_token",
			Kind: client.KindFailed,
		}
	}
	return err
}

func rewriteSessionMachineWallError(err error, prov, wallFlag string) error {
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "wall_floor" {
		return err
	}
	cp := *ue
	if w := strings.TrimSpace(wallFlag); w != "" && !strings.EqualFold(w, client.WallAuto) {
		cp.Hint = fmt.Sprintf("%s new --machine %s --wall %s --downgrade (records a downgrade)", brand.Name, prov, w)
	} else {
		cp.Hint = fmt.Sprintf("%s new --machine %s --downgrade (records a downgrade)", brand.Name, prov)
	}
	return &cp
}
