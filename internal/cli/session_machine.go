package cli

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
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
	prep, err := prepareNewP114(cmd, stub, settings, o.dir, o.worktree, o.p114)
	if err != nil {
		return err
	}
	defer prep.cleanup()

	if m.countMode {
		return runNewMachineCount(cmd, p, m, o, settings, rawSettings, prep)
	}
	sessName := sessionMachineName(o, prep)
	h, s, err := createAndStartSessionMachine(cmd, p, m, o, settings, rawSettings, prep, sessName)
	if err != nil {
		return err
	}
	if m.nonTTYExec {
		return finishAutoNonTTYExec(cmd, h, s, m.userArgv, o.rm)
	}
	return finishNewSingle(cmd, h, s, o)
}

func sessionMachineName(o newOpts, prep *preparedNewP114) string {
	if s := strings.TrimSpace(o.name); s != "" {
		return s
	}
	if prep != nil && prep.defaultName != "" {
		return prep.defaultName
	}
	return defaultCountBase(o.dir, o.agent)
}

func runNewMachineCount(
	cmd *cobra.Command,
	p provider.Provider,
	m parsedNewMode,
	o newOpts,
	settings, rawSettings client.Settings,
	prep *preparedNewP114,
) error {
	base := sessionMachineName(o, prep)
	type item struct {
		name    string
		host    string
		session *client.Session
		err     error
	}
	results := make([]item, 0, o.count)
	started := 0
	var firstErr error
	for i := 1; i <= o.count; i++ {
		sessName := fmt.Sprintf("%s-%d", base, i)
		oneMode := m
		oneMode.countMode = false
		h, s, err := createAndStartSessionMachine(cmd, p, oneMode, o, settings, rawSettings, prep, sessName)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, item{name: sessName, err: err})
			continue
		}
		started++
		results = append(results, item{name: sessName, host: h.Name, session: s})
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
	errOut := ioOf(cmd).ErrOut
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(errOut, "Failed %s: %s.\n", shown(r.name), shown(describe(r.err, cmd).msg))
			continue
		}
		say(cmd, "Started %s/%s (%s, %s).\n", shown(r.host), shown(r.session.ID), shown(r.session.Name), shown(r.session.Agent))
	}
	if firstErr != nil {
		r := describe(firstErr, cmd)
		if r.try != "" {
			fmt.Fprintf(errOut, "\nTry: %s\n", shown(r.try))
		}
		return silentError{code: exitCode(r.kind)}
	}
	return nil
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
	prep *preparedNewP114,
	sessName string,
) (client.Host, *client.Session, error) {
	ctx := cmd.Context()
	if err := client.CheckSessionName(sessName); err != nil {
		return client.Host{}, nil, err
	}
	hostName := "m-" + sessName
	if !client.ValidHostName(hostName) {
		return client.Host{}, nil, &client.UserError{
			Msg:  fmt.Sprintf("%q cannot name a session machine host", hostName),
			Hint: "Pass --name with letters, digits, dashes or underscores.",
			Code: "bad_name",
			Kind: client.KindUsage,
		}
	}
	if _, err := client.FindHost(hostName); err == nil {
		return client.Host{}, nil, &client.UserError{
			Msg:  "there is already a host called " + hostName,
			Hint: fmt.Sprintf("%s new --machine %s --name <another-name>, or %s host rm %s --destroy", brand.Name, p.Name(), brand.Name, client.ShellQuote(hostName)),
			Code: "host_exists",
		}
	}
	unlock, err := client.LockHost(ctx, hostName, "new --machine")
	if err != nil {
		return client.Host{}, nil, err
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
	h, err := onboard.Create(ctx, p, req)
	if err != nil {
		return client.Host{}, nil, translateMachineCreateError(p.Name(), err)
	}
	fmt.Fprintf(w, "  ✓ created %s %s in %s\n\n", h.Machine.Provider, h.Machine.ID, time.Since(start).Round(time.Second))

	rollback := func(cause error) (client.Host, *client.Session, error) {
		rollbackSessionMachine(ctx, cmd, h)
		return client.Host{}, nil, cause
	}
	if ctx.Err() != nil {
		return rollback(prompts(cmd).cancelOf(ctx.Err()))
	}

	// Step 3: prepare the machine as `host add` does, with root steps in mode
	// `run` without a prompt (spec 21.8 step 3, Q29). When the caller asks for
	// `--wall none --downgrade`, skip the sandbox test boot so a failing
	// template can still run at none with a recorded downgrade from gvisor.
	pr := &prompter{ctx: ctx, out: w}
	consent := func(string) (bool, error) { return true, nil }
	opts := hostAddOpts{
		noSandbox:    strings.EqualFold(strings.TrimSpace(o.wallLevel), api.LevelNone) && o.downgrade,
		rootStepMode: "run",
		installYes:   true,
		skipAgents:   true,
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
	// exposed-only), layers, and start the session.
	oneOpts := o
	oneOpts.name = sessName
	oneMode := m
	oneMode.host = h
	res, err := dialAndPrepareNew(cmd, settings, rawSettings, &oneMode, oneOpts, prep)
	if err != nil {
		return rollback(rewriteSessionMachineWallError(err, p.Name(), o.wallLevel))
	}
	conn, a := res.conn, res.args
	if m.nonTTYExec {
		a.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
		a.RemoveOnExit = false
		a.RemoveWaitAttach = false
	}
	s, err := startNewWithP114(cmd, conn, oneMode.host, a, prep)
	conn.Close()
	if err != nil {
		return rollback(err)
	}
	if oneMode.host.Machine != nil {
		oneMode.host.Machine.SessionID = s.ID
		// cli-spec 5.1 rule 7 keeps SaveHost cancellable; onboard.Create already
		// saved Machine.Session so rm matches by name if a late cancel drops SessionID.
		_ = client.SaveHost(ctx, oneMode.host)
	}
	client.RememberSession(oneMode.host.Name, *s)
	return oneMode.host, s, nil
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

// applySessionMachineSecrets records every non-SSH secret passed to a
// per-session machine as an exposed secret (isolation spec 21.8 step 6, Q22).
func applySessionMachineSecrets(a *client.NewArgs) {
	if len(a.Secrets) == 0 {
		return
	}
	sshSet := make(map[string]bool, len(a.SSHKeys))
	for _, k := range a.SSHKeys {
		sshSet[k] = true
	}
	exposed := make([]string, 0, len(a.Secrets))
	seen := make(map[string]bool, len(a.Secrets))
	for _, name := range a.ExposedSecrets {
		if trimmed := strings.TrimSpace(name); trimmed != "" && !sshSet[trimmed] && !seen[trimmed] {
			seen[trimmed] = true
			exposed = append(exposed, trimmed)
		}
	}
	for name := range a.Secrets {
		if !sshSet[name] && !seen[name] {
			seen[name] = true
			exposed = append(exposed, name)
		}
	}
	sort.Strings(exposed)
	a.ExposedSecrets = exposed
	a.SecretBinds = nil
}
