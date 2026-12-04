package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
	hosts, err := storeOf(cmd).LoadHosts()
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

	var resolvedArgs client.NewArgs
	hooks := newAutoPlaceHooks(cmd, m, o, settings, rawSettings, req, func(a client.NewArgs) {
		resolvedArgs = a
	})
	outcome, err := client.Place(cmd.Context(), hosts, req, hooks)
	if err != nil {
		return err
	}
	if m.nonTTYExec {
		printHostRuleAttribution(cmd, o.asJSON, nil, outcome.Chosen.Host.Name, m.hostSource, m.hostReason)
		return finishNewNonTTYExec(cmd, outcome.Chosen.Host, outcome.Session, resolvedArgs, m.userArgv, o.rm)
	}
	printHostRuleAttribution(cmd, o.asJSON, nil, outcome.Chosen.Host.Name, m.hostSource, m.hostReason)
	return finishNewSingle(cmd, outcome.Chosen.Host, outcome.Session, o)
}

func runNewAutoDryRun(cmd *cobra.Command, hosts []client.Host, req client.PlaceRequest, asJSON bool) error {
	res := client.EvaluatePlaceDryRun(cmd.Context(), storeOf(cmd), hosts, req, autoFetchFacts)
	for _, w := range res.Warnings {
		note(cmd, "prepared_drift", w)
	}
	if asJSON {
		return printJSONCmd(cmd, mapPlaceDryRun(client.ExplainJSON(res.Ranked, res.Rejected, req.Need)))
	}
	return outPrintf(cmd, "%s", client.Explain(res.Ranked, res.Rejected, req.Need))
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
		oneOpts := o
		oneOpts.name = sessName
		oneMode := m
		oneMode.countMode = false
		hooks := newAutoPlaceHooks(cmd, oneMode, oneOpts, settings, rawSettings, req, nil)
		out, err := client.Place(ctx, hosts, req, hooks)
		if err != nil {
			if stopped(ctx) || isCancel(err) {
				cancelErr = prompts(cmd).cancelOf(err)
				break
			}
			err = adjustNewCountNoRoomHint(err, o.count, started, req.Need.MinLevel == api.LevelMicroVM || req.Need.MinLevel == "")
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, newCountResult{name: sessName, err: err})
			continue
		}
		started++
		results = append(results, newCountResult{name: sessName, host: out.Chosen.Host.Name, session: out.Session})
	}
	if cancelErr != nil {
		if len(results) > 0 {
			if rerr := reportNewCountResults(cmd, results, "", firstErr, o.asJSON); rerr != nil {
				var se silentError
				if !errors.As(rerr, &se) {
					return rerr
				}
			}
		}
		return cancelErr
	}
	if started == 0 && firstErr != nil {
		return firstErr
	}
	return reportNewCountResults(cmd, results, "", firstErr, o.asJSON)
}

func autoPlaceHooks(cmd *cobra.Command, startFn func(context.Context, client.Candidate) (*client.Session, error)) client.PlaceHooks {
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
		Start: startFn,
	}
}

func newAutoPlaceHooks(cmd *cobra.Command, m parsedNewMode, o newOpts, settings, rawSettings client.Settings, req client.PlaceRequest, onResolved func(client.NewArgs)) client.PlaceHooks {
	return autoPlaceHooks(cmd, func(_ context.Context, c client.Candidate) (*client.Session, error) {
		return startNewAutoCandidate(cmd, m, o, settings, rawSettings, req.Need, c, onResolved) //nolint:contextcheck // startNewAutoCandidate reads cmd.Context(), which is the same context passed to Place
	})
}

func startNewAutoCandidate(
	cmd *cobra.Command,
	m parsedNewMode,
	o newOpts,
	settings, rawSettings client.Settings,
	baseNeed api.Need,
	c client.Candidate,
	onResolved func(client.NewArgs),
) (*client.Session, error) {
	candCopy := c
	needCopy := baseNeed
	req, err := buildCLIStartRequest(cmd, c.Host, settings, rawSettings, m, o, &candCopy, &needCopy)
	if err != nil {
		return nil, err
	}
	if m.nonTTYExec {
		applyNonTTYExecPlaceholderReq(&req)
	}
	res, err := appFrom(cmd).engine.StartSession(cmd.Context(), req, sessionObserver(cmd))
	if err != nil {
		return nil, err
	}
	if onResolved != nil {
		onResolved(res.ResolvedArgs)
	}
	return res.Session, nil
}

func buildAutoPlaceRequest(cmd *cobra.Command, wallFlag string, o newOpts, settings client.Settings) (client.PlaceRequest, error) {
	memFlag, hasMemFlag, err := parseMemoryPairFlags(cmd, o.resources.memory, o.resources.memoryMax)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	cpusFlag, hasCPUsFlag, err := parseCPUsFlag(cmd, o.resources.cpus)
	if err != nil {
		return client.PlaceRequest{}, err
	}
	return client.BuildPlaceRequest(client.PlaceRequestOptions{
		Settings:  settings,
		WallFlag:  wallFlag,
		Need:      o.need,
		Agent:     o.agent,
		Image:     o.image,
		Memory:    memFlag,
		HasMemory: hasMemFlag,
		CPUs:      cpusFlag,
		HasCPUs:   hasCPUsFlag,
		Secrets:   o.secrets,
		Expose:    o.expose,
		SSHKeys:   o.sshKeys,
		AllowWake: o.allowWake,
	})
}
