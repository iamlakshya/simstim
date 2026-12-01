package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Test hooks for `new auto` and `run --host auto` automatic placement.
var (
	autoFetchFacts = client.FetchFacts
	autoFetchFresh = client.FetchHostFactsFresh
	autoWakeHost   = defaultAutoWakeHost
)

func checkNonAutoPlaceFlags(o newOpts) error {
	if !o.dryRun && len(o.need) == 0 && !o.allowWake {
		return nil
	}
	return &client.UserError{
		Msg:  "--need, --dry-run and --allow-wake apply only with `new auto`",
		Hint: brand.Name + " new auto --dry-run",
		Code: "flags_conflict",
		Kind: client.KindUsage,
	}
}

func runNewAuto(cmd *cobra.Command, m parsedNewMode, o newOpts, settings, rawSettings client.Settings) error {
	req, err := buildAutoPlaceRequest(cmd, m.wallLevel, o, settings)
	if err != nil {
		return err
	}
	hosts, err := client.LoadHosts()
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return &client.UserError{
			Msg:  "no hosts yet",
			Hint: brand.Name + " host add <name>",
			Code: "no_hosts",
		}
	}
	if o.dryRun {
		return runNewAutoDryRun(cmd, hosts, req, o.asJSON)
	}
	if m.countMode {
		return runNewAutoCount(cmd, m, o, hosts, req, settings, rawSettings)
	}

	hooks := newAutoPlaceHooks(cmd, m, o, settings, rawSettings, req)
	outcome, err := client.Place(cmd.Context(), hosts, req, hooks)
	if err != nil {
		return err
	}
	if m.nonTTYExec {
		printHostRuleAttribution(cmd, o.asJSON, nil, outcome.Chosen.Host.Name, m.hostSource, m.hostReason)
		return finishAutoNonTTYExec(cmd, outcome.Chosen.Host, outcome.Session, m.userArgv, o.rm)
	}
	printHostRuleAttribution(cmd, o.asJSON, nil, outcome.Chosen.Host.Name, m.hostSource, m.hostReason)
	return finishNewSingle(cmd, outcome.Chosen.Host, outcome.Session, o)
}

func runNewAutoDryRun(cmd *cobra.Command, hosts []client.Host, req client.PlaceRequest, asJSON bool) error {
	pool, excluded := client.SelectPool(hosts, req)
	var fetched map[string]client.FactsResult
	if len(pool) > 0 {
		fetched = autoFetchFacts(cmd.Context(), pool, client.DefaultFactsDeadline)
	}
	recent, _ := client.LoadPlacements(cmd.Context())
	cands := client.BuildCandidates(pool, fetched)
	passed, rej := client.Filter(cands, req.Need, req, recent)
	for _, r := range rej {
		if r.Warning != "" {
			note(cmd, "prepared_drift", r.Warning)
		}
	}
	allRejected := append(append([]client.Candidate(nil), excluded...), rej...)
	ranked := client.Rank(passed, req.Settings, req.Need, recent, time.Now())

	if asJSON {
		return printJSONCmd(cmd, mapPlaceDryRun(client.ExplainJSON(ranked, allRejected, req.Need)))
	}
	outPrintf(cmd, "%s", client.Explain(ranked, allRejected, req.Need))
	return nil
}

func mapPlaceDryRun(in client.PlaceDryRunJSON) schema.PlaceDryRun {
	cands := make([]schema.PlaceCandidate, len(in.Candidates))
	for i, c := range in.Candidates {
		cands[i] = schema.PlaceCandidate{
			Host:         c.Host,
			Level:        c.Level,
			RoomBytes:    c.RoomBytes,
			RTTMs:        c.RTTMs,
			Wake:         c.Wake,
			Verdict:      c.Verdict,
			Reason:       c.Reason,
			Warning:      c.Warning,
			ImageCached:  c.ImageCached,
			NeedsRuntime: c.NeedsRuntime,
		}
	}
	return schema.PlaceDryRun{
		V: schema.Version,
		Need: schema.PlaceNeed{
			Memory:   in.Need.Memory,
			CPUs:     in.Need.CPUs,
			Disk:     in.Need.Disk,
			Arch:     in.Need.Arch,
			MinLevel: in.Need.MinLevel,
			Image:    in.Need.Image,
			Runtime:  append([]string(nil), in.Need.Runtime...),
		},
		Chosen:     in.Chosen,
		Reason:     in.Reason,
		Candidates: cands,
	}
}

func runNewAutoCount(cmd *cobra.Command, m parsedNewMode, o newOpts, hosts []client.Host, req client.PlaceRequest, settings, rawSettings client.Settings) error {
	base := o.name
	if base == "" {
		base = defaultCountBase(o.dir, o.agent)
	}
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
		oneOpts := o
		oneOpts.name = sessName
		oneMode := m
		oneMode.countMode = false
		hooks := newAutoPlaceHooks(cmd, oneMode, oneOpts, settings, rawSettings, req)
		out, err := client.Place(cmd.Context(), hosts, req, hooks)
		if err != nil {
			err = adjustNewCountNoRoomHint(err, o.count, started, req.Need.MinLevel == api.LevelMicroVM || req.Need.MinLevel == "")
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, item{name: sessName, err: err})
			continue
		}
		started++
		results = append(results, item{name: sessName, host: out.Chosen.Host.Name, session: out.Session})
	}
	if started == 0 && firstErr != nil {
		return firstErr
	}
	if o.asJSON {
		out := make([]any, 0, len(results))
		for _, r := range results {
			if r.err != nil {
				out = append(out, countErrorItem{Name: r.name, Error: reportErrorJSON(r.err, cmd)})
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
			errPrintf(cmd, "Failed %s: %s.\n", shown(r.name), shown(describe(r.err, cmd).msg))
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

func newAutoPlaceHooks(cmd *cobra.Command, m parsedNewMode, o newOpts, settings, rawSettings client.Settings, req client.PlaceRequest) client.PlaceHooks {
	return client.PlaceHooks{
		FetchFacts: autoFetchFacts,
		FetchFresh: autoFetchFresh,
		OnWarning: func(msg string) {
			note(cmd, "prepared_drift", msg)
		},
		ConfirmPaidWake: func(h client.Host) (bool, error) {
			p := prompts(cmd)
			q := fmt.Sprintf("No awake host can take it. Wake %s (%s, billed while it runs)?", h.Name, h.WakeDescription())
			return p.confirm(cmd.Context(), qAllowWake, q, "a yes to wake "+h.Name)
		},
		Wake: func(ctx context.Context, h client.Host) error {
			say(cmd, "Waking %s…\n", shown(h.Name))
			return autoWakeHost(ctx, h)
		},
		Start: func(_ context.Context, c client.Candidate) (*client.Session, error) {
			return startNewAutoCandidate(cmd, m, o, settings, rawSettings, req.Need, c) //nolint:contextcheck // startNewAutoCandidate reads cmd.Context(), which is the same context passed to Place
		},
	}
}

func startNewAutoCandidate(
	cmd *cobra.Command,
	m parsedNewMode,
	o newOpts,
	settings, rawSettings client.Settings,
	baseNeed api.Need,
	c client.Candidate,
) (*client.Session, error) {
	candCopy := c
	needCopy := baseNeed
	req, err := buildCLIStartRequest(cmd, c.Host, settings, rawSettings, m, o, &candCopy, &needCopy)
	if err != nil {
		return nil, err
	}
	if m.nonTTYExec {
		req.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
		req.RemoveOnExit = false
		req.RemoveWaitAttach = false
	}
	res, err := appFrom(cmd).engine.StartSession(cmd.Context(), req, sessionObserver(cmd))
	if err != nil {
		return nil, err
	}
	return res.Session, nil
}

func finishAutoNonTTYExec(cmd *cobra.Command, h client.Host, s *client.Session, userArgv []string, rm bool) error {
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

func buildAutoPlaceRequest(cmd *cobra.Command, wallFlag string, o newOpts, settings client.Settings) (client.PlaceRequest, error) {
	spec, err := client.ParseNeedFlag(o.need)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	minLevel, err := client.ResolveAutoMinLevel(settings, wallFlag)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	memFlag, hasMemFlag, err := parseMemoryPairFlags(cmd, o.p114.memory, o.p114.memoryMax)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	cpusFlag, hasCPUsFlag, err := parseCPUsFlag(cmd, o.p114.cpus)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	sizes, err := client.ResolveSandboxSizes(settings, client.Host{})
	if err != nil {
		return client.PlaceRequest{}, err
	}
	defCPUs, defMem := agents.DefaultSize(o.agent)
	mem := sizes.Memory
	if hasMemFlag {
		mem = memFlag
	}
	if mem <= 0 {
		if sm, serr := client.SettingsMemoryMax(settings); serr == nil && sm > 0 {
			mem = sm
		} else {
			mem = defMem
		}
	}
	cpus := sizes.CPUs
	if hasCPUsFlag {
		cpus = cpusFlag
	}
	if cpus <= 0 {
		cpus = defCPUs
	}
	img := strings.TrimSpace(o.image)
	imgPinned := img != ""
	if img == "" {
		img = strings.TrimSpace(settings.Sandbox.Image)
	}
	if img == "" {
		img = image.DefaultRef + "@" + image.DefaultDigest
	}

	askedSecrets := append(append([]string(nil), settings.Sandbox.Secrets...), o.secrets...)
	secretNames := client.GatewaySecretNames(settings, client.Host{}, o.agent, minLevel, askedSecrets, o.expose)
	sshKeys, err := client.MergeSSHKeyLayers(settings.Sandbox.SSHKeys, nil, o.sshKeys)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	allSecrets := append(append([]string(nil), secretNames...), sshKeys...)

	return client.PlaceRequest{
		Settings:     settings,
		MemoryPinned: hasMemFlag,
		CPUsPinned:   hasCPUsFlag,
		ImagePinned:  imgPinned,
		Need: api.Need{
			Memory:   mem,
			CPUs:     cpus,
			Disk:     sizes.DiskMax,
			Arch:     spec.Arch,
			MinLevel: minLevel,
			Image:    img,
		},
		Features:    spec.Features,
		AllowShared: spec.AllowShared,
		Secrets:     allSecrets,
		AllowWake:   o.allowWake,
	}, nil
}
