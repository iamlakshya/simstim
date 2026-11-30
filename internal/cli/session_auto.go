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
	"github.com/iamlakshya/simstim/internal/wall"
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
		return finishAutoNonTTYExec(cmd, outcome.Chosen.Host, outcome.Session, m.userArgv, o.rm)
	}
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
			return p.confirm(qAllowWake, q, "a yes to wake "+h.Name)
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
	ctx := cmd.Context()
	h := c.Host
	need := c.Need
	if need.Memory == 0 && need.MinLevel == "" {
		need = baseNeed
	}
	targetWall := client.ResolveAutoStartWall(c, baseNeed)
	prep, err := prepareNewP114(cmd, h, settings, o.dir, o.worktree, o.p114)
	if err != nil {
		return nil, err
	}
	defer prep.cleanup()

	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	conn, err := client.Dial(dctx, h, true)
	if err != nil {
		cancel()
		return nil, err
	}
	defer conn.Close()

	if c.NeedsRuntime && conn.HasFeature("runtime") {
		if err := ensureCandidateRuntime(ctx, dctx, cmd, conn, h, c); err != nil {
			cancel()
			return nil, err
		}
	}

	wallPlan, err := client.ResolveWall(h, settings, targetWall, o.downgrade, func() (wall.Level, error) {
		return probeConnWallFloor(dctx, conn)
	})
	if err != nil {
		cancel()
		return nil, err
	}
	earlyRepoOrigin := ""
	if prep != nil && prep.seeds != nil && len(prep.seeds.Items) == 1 && prep.seeds.Items[0].Origin != "" {
		earlyRepoOrigin = api.NormalizeRepoOrigin(prep.seeds.Items[0].Origin)
	}
	sshKeyNames, values, secretBinds, err := resolveNewSecrets(dctx, cmd, settings, &h, conn, o, wallPlan.Level, earlyRepoOrigin)
	if err != nil {
		cancel()
		return nil, err
	}
	printWallNotices(cmd, wallPlan)
	layerPrep, err := resolveNewSessionLayers(dctx, cmd, conn, h, rawSettings, o, prep, wallPlan.Floor)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := reconcileNewLayers(dctx, cmd, conn, &h, settings, o, &wallPlan, prep, layerPrep, &sshKeyNames, &values, &secretBinds); err != nil {
		cancel()
		return nil, err
	}
	cancel()

	cols, rows := ioOf(cmd).Size()
	needCopy := need
	a := client.TerminalArgs(client.NewArgs{
		Agent: o.agent, Cwd: client.RemotePath(o.dir), MakeFolder: o.mkdir, Name: o.name,
		Worktree: o.worktree, Base: o.base, Inline: o.inline,
		Secrets: values, SecretBinds: secretBinds, ExposedSecrets: o.expose, SSHKeys: sshKeyNames,
		Wall: wallPlan.Level, Downgrade: wallPlan.Downgraded,
		WallFloor: wallPlan.Floor, DowngradedFrom: wallPlan.DowngradedFrom,
		Preset: o.preset, Profile: o.profile, NetworkAllow: o.allow, NetworkDeny: o.deny,
		Image: o.image, KeepSystem: o.keepSystem, Docker: o.docker, Task: o.task,
		RemoveOnExit:     o.rm,
		RemoveWaitAttach: o.rm && !o.detach && !m.countMode && !m.nonTTYExec,
		Need:             &needCopy,
		PlacedBy:         client.HostAuto,
		PlaceReason:      c.Reason,
	}, cols, rows)
	applyMergedPolicyToNewArgs(&a, layerPrep)
	if len(m.userArgv) > 0 {
		a.Argv = m.userArgv
	}
	if m.nonTTYExec {
		a.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
		a.RemoveOnExit = false
		a.RemoveWaitAttach = false
	}
	if o.setup || o.noSetup {
		a.Setup = setupValue(o.setup)
	}

	s, err := startNewWithP114(cmd, conn, h, a, prep)
	if err != nil {
		return nil, err
	}
	client.RememberSession(h.Name, *s)
	return s, nil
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

func ensureCandidateRuntime(ctx, dctx context.Context, cmd *cobra.Command, conn *client.Conn, h client.Host, c client.Candidate) error {
	arch := ""
	if c.Facts != nil {
		arch = c.Facts.Arch
	}
	manifest := runtimeManifestFunc()
	if arch == "" || len(manifest.ItemsForArch(arch)) == 0 {
		return nil
	}
	t, err := client.HostTransport(dctx, h, false)
	if err != nil {
		return err
	}
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer rcancel()
	_, err = client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
		Manifest:    manifest,
		Arch:        arch,
		Transport:   t,
		Interactive: prompts(cmd).on,
		Out:         ioOf(cmd).ErrOut,
	})
	return err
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
