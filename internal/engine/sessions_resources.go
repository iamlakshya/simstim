package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// StartResourceOptions holds sizing, environment, copy-in and seed inputs for
// preparing laptop-side session start resources (isolation spec P1.14).
type StartResourceOptions struct {
	Dir         string
	DirExplicit bool
	Worktree    bool
	CPUs        int
	CPUsSet     bool
	Memory      int64
	MemorySet   bool
	EnvFlags    []string
	EnvFiles    []string
	CopyFlags   []string
	SeedDirs    []string
	SeedDirty   bool
}

// StartSessionResources holds resolved sizing, environment variables, laptop
// copy-in items and prepared git seed bundles for a session start. Callers
// must call Cleanup when finished.
type StartSessionResources struct {
	CPUs           int
	MemMax         int64
	DiskMax        int64
	Checkpoints    *int
	IdleStop       string
	IdleKeepMemory *bool
	CopyMax        int64
	MaxRun         time.Duration
	Env            map[string]string
	CopyItems      []client.CopyInItem
	CLICopySpecs   []string
	Seeds          *client.PreparedSeeds
	SeedWorkspace  bool
	DefaultName    string
}

// Cleanup releases any temporary seed bundle files.
func (r *StartSessionResources) Cleanup() {
	if r != nil && r.Seeds != nil {
		r.Seeds.Cleanup()
	}
}

// NeedsStaging reports whether copy-in files or seed bundles must be uploaded
// over SFTP via DeferStart + StartDeferred.
func (r *StartSessionResources) NeedsStaging() bool {
	if r == nil {
		return false
	}
	return len(r.CopyItems) > 0 || (r.Seeds != nil && len(r.Seeds.Items) > 0)
}

// ApplySizing copies sizing, checkpoint, idle-stop, max-run and env settings
// from r onto a.
func (r *StartSessionResources) ApplySizing(a *client.NewArgs) {
	if a == nil || r == nil {
		return
	}
	a.CPUs = r.CPUs
	a.DiskMax = r.DiskMax
	a.Checkpoints = cloneIntPtr(r.Checkpoints)
	a.IdleStop = r.IdleStop
	a.IdleKeepMemory = cloneBoolPtr(r.IdleKeepMemory)
	a.Env = r.Env
	if r.MemMax != 0 {
		a.MemoryMax = r.MemMax
	}
	if r.MaxRun > 0 {
		secs := int64(r.MaxRun / time.Second)
		if secs < 1 {
			secs = 1
		}
		a.MaxRunSeconds = secs
	}
}

func seedRepoOrigin(res *StartSessionResources) string {
	if res != nil && res.Seeds != nil && len(res.Seeds.Items) >= 1 && res.Seeds.Items[0].Origin != "" {
		return api.NormalizeRepoOrigin(res.Seeds.Items[0].Origin)
	}
	return ""
}

// PrepareStartResources validates and builds sizing, environment, copy-in
// items and seed bundles for a session start without touching process globals.
func (e *Engine) PrepareStartResources(ctx context.Context, h client.Host, settings client.Settings, opts StartResourceOptions, obs Observer) (*StartSessionResources, error) {
	obs = SafeObserver(obs)
	if opts.SeedDirty && len(opts.SeedDirs) == 0 {
		hint := brand.Name + " new --seed . --seed-dirty"
		if h.Name != "" {
			hint = brand.Name + " new " + safeHostHintArg(h.Name) + " --seed . --seed-dirty"
		}
		return nil, &client.UserError{
			Msg:  "--seed-dirty needs --seed",
			Hint: hint,
			Code: "bad_flag",
			Kind: client.KindUsage,
		}
	}
	if len(opts.SeedDirs) > 0 && opts.Worktree {
		return nil, &client.UserError{
			Msg:  "--seed and --worktree cannot go together",
			Hint: "Use --seed alone to clone from this laptop, or --worktree for a repository already on the host.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return nil, err
	}
	res := &StartSessionResources{
		CPUs:           sizes.CPUs,
		MemMax:         sizes.Memory,
		DiskMax:        sizes.DiskMax,
		Checkpoints:    cloneIntPtr(sizes.Checkpoints),
		IdleStop:       sizes.IdleStop,
		IdleKeepMemory: cloneBoolPtr(sizes.IdleKeepMemory),
		CopyMax:        sizes.CopyMax,
		MaxRun:         sizes.MaxRun,
	}
	if opts.CPUsSet {
		res.CPUs = opts.CPUs
	}
	if opts.MemorySet {
		res.MemMax = opts.Memory
	}
	env, err := client.ResolveEnv(settings, h, opts.EnvFiles, opts.EnvFlags, e.store.LookupEnv)
	if err != nil {
		return nil, err
	}
	res.Env = env

	copyItems, cliCopySpecs, err := prepareCopyInItems(settings, h, opts.CopyFlags, sizes.CopyMax)
	if err != nil {
		return nil, err
	}
	res.CopyItems = copyItems
	res.CLICopySpecs = cliCopySpecs

	if len(opts.SeedDirs) > 0 {
		explicitDir := ""
		if opts.DirExplicit {
			explicitDir = opts.Dir
		}
		seeds, err := client.PrepareSeeds(ctx, opts.SeedDirs, explicitDir, opts.SeedDirty, sizes.SeedMax, func(ev client.SeedProgress) {
			if ev.Kind == client.SeedProgressUntracked && len(ev.Files) > 0 {
				obs.Step(Step{
					ID:      "session.seed.untracked",
					State:   StepRunning,
					Message: fmt.Sprintf("Sending %d untracked file(s) from %s", len(ev.Files), ev.Repo),
					Detail:  map[string]any{"seed_progress": ev},
				})
			}
		})
		if err != nil {
			return nil, err
		}
		res.Seeds = seeds
		if !opts.DirExplicit {
			res.SeedWorkspace = true
			if len(seeds.Items) == 1 {
				res.DefaultName = seeds.Items[0].Name
			}
		}
	}
	return res, nil
}

func prepareCopyInItems(settings client.Settings, h client.Host, copyFlags []string, copyMax int64) (items []client.CopyInItem, cliSpecs []string, err error) {
	var copySpecs []string
	copySpecs = append(copySpecs, settings.Sandbox.CopyIn...)
	if h.Sandbox != nil {
		copySpecs = append(copySpecs, h.Sandbox.CopyIn...)
	}
	copySpecs = append(copySpecs, copyFlags...)
	if len(copySpecs) == 0 {
		return nil, nil, nil
	}
	items, err = client.ParseCopyInSpecs(copySpecs, "")
	if err != nil {
		return nil, nil, err
	}
	if err := client.ValidateCopyIn(items, copyMax, client.DefaultCopyInMaxEntries); err != nil {
		return nil, nil, err
	}
	if len(copyFlags) > 0 {
		cliItems, err := client.ParseCopyInSpecs(copyFlags, "")
		if err != nil {
			return nil, nil, err
		}
		cliSpecs = make([]string, len(cliItems))
		for i, it := range cliItems {
			cliSpecs[i] = it.LocalPath + ":" + it.GuestPath
		}
	}
	return items, cliSpecs, nil
}

// StartWithResources creates a session with P1.14 sizing and optional deferred
// SFTP staging of copy-in files and seed bundles.
func (e *Engine) StartWithResources(
	ctx context.Context,
	conn SessionConn,
	h client.Host,
	a client.NewArgs,
	res *StartSessionResources,
	req StartSessionRequest,
	obs Observer,
) (*StartSessionResult, error) {
	return e.startWithResources(ctx, conn, h, a, res, req, obs)
}

func (e *Engine) startWithResources(
	ctx context.Context,
	conn SessionConn,
	h client.Host,
	a client.NewArgs,
	res *StartSessionResources,
	req StartSessionRequest,
	obs Observer,
) (*StartSessionResult, error) {
	a.HostName = h.Name
	createReq := CreateSessionRequest{
		Host:               h,
		Conn:               conn,
		Args:               a,
		SetupAnswers:       req.SetupAnswers,
		SetupAnswered:      req.SetupAnswered,
		GrantAnswers:       req.GrantAnswers,
		GrantAnswered:      req.GrantAnswered,
		ReturnQuestions:    req.ReturnQuestions,
		SkipRuntimeUpgrade: req.SkipRuntimeUpgrade,
		Interactive:        req.Interactive,
		RuntimeManifest:    req.RuntimeManifest,
		LoadSetupAnswers:   req.LoadSetupAnswers,
		LoadGrantAnswers:   req.LoadGrantAnswers,
		RememberSetup:      req.RememberSetup,
		RememberGrants:     req.RememberGrants,
	}
	if a.In != "" || res == nil {
		return e.CreateSession(ctx, createReq, obs)
	}
	res.ApplySizing(&a)
	createReq.Args = a
	if !res.NeedsStaging() {
		return e.CreateSession(ctx, createReq, obs)
	}
	ds, ok := connCap[deferredSessionStarter](conn)
	if !ok || !ds.HasFeature(api.FeatureSFTP) || !ds.HasFeature(api.FeatureSeed) {
		return nil, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for --copy and --seed",
			Hint: brand.Name + " host add " + safeHostHintArg(h.Name) + " (updates the helper)",
			Code: "helper_old",
		}
	}
	if err := ds.RequireSSHKeysContext(e.clientCtx(ctx), a); err != nil {
		return nil, err
	}
	secrets, secretBinds, exposedSecrets, sshKeys := a.Secrets, a.SecretBinds, a.ExposedSecrets, a.SSHKeys
	a.Secrets, a.SecretBinds, a.ExposedSecrets, a.SSHKeys = nil, nil, nil, nil
	a.DeferStart = true
	a.CopyIn = client.ToAPICopyInSpecs(res.CopyItems)
	if res.SeedWorkspace {
		a.SeedWorkspace = true
		a.Cwd = ""
		if a.Name == "" && res.DefaultName != "" {
			a.Name = res.DefaultName
		}
	}
	if a.Repo == "" && res.Seeds != nil && len(res.Seeds.Items) == 1 && res.Seeds.Items[0].Origin != "" {
		a.Repo = client.NormalizeRepoOrigin(res.Seeds.Items[0].Origin)
	}
	seedSandboxFile, err := SelectSeedSandboxFile(res.Seeds)
	if err != nil {
		return nil, err
	}
	a.RepoSandboxFile = seedSandboxFile
	if a.Setup != api.SetupSkip {
		seedSetup, err := SelectSeedSetupScripts(res.Seeds)
		if err != nil {
			return nil, err
		}
		a.RepoSetup = seedSetup
	}
	createReq.Args = a
	created, err := e.CreateSession(ctx, createReq, obs)
	if err != nil {
		return created, err
	}
	s := created.Session
	cleanupDeferred := func(origErr error) error {
		cctx, cancel := context.WithTimeout(e.clientCtx(context.WithoutCancel(ctx)), 15*time.Second)
		defer cancel()
		if _, derr := ds.Delete(cctx, s.ID); derr != nil {
			addr := sessionAddress(h.Name, s.ID)
			emitNoteStep(obs, "session.deferred_cleanup_failed", "deferred_cleanup_failed",
				fmt.Sprintf("Could not remove staged session %s after start failure: %v.", addr, derr))
			return attachDeferredCleanupError(origErr, h.Name, s.ID, derr)
		}
		return origErr
	}

	copyFiles, seedSpecs, err := e.uploadStagedResources(ctx, h, s.ID, res)
	if err != nil {
		return nil, cleanupDeferred(err)
	}
	sctx, scancel := context.WithTimeout(e.clientCtx(ctx), 10*time.Minute)
	defer scancel()
	started, err := ds.StartDeferred(sctx, api.SessionStartArgs{
		ID:             s.ID,
		CopyFiles:      copyFiles,
		Seeds:          seedSpecs,
		Secrets:        secrets,
		SecretBinds:    secretBinds,
		ExposedSecrets: exposedSecrets,
		SSHKeys:        sshKeys,
	})
	if err != nil {
		if !HasStartFailedSession(err) {
			return nil, cleanupDeferred(err)
		}
		return nil, EnrichStartFailedError(h.Name, err)
	}
	if len(res.CLICopySpecs) > 0 {
		if rerr := e.store.RememberCopyIn(h.Name, started.ID, res.CLICopySpecs); rerr != nil {
			emitWarningStep(obs, "session.copy_in_remember_warning", "copy_in_remember", &client.UserError{
				Msg:  fmt.Sprintf("could not save --copy restore info for %s: %v", started.ID, rerr),
				Hint: "Check that you can write to " + e.store.StateDir() + ".",
				Code: "copy_in_remember",
			})
		}
	}
	if len(s.Notes) > 0 {
		started.Notes = append(slices.Clone(s.Notes), started.Notes...)
	}
	created.Session = started
	created.ResolvedArgs.Secrets = secrets
	created.ResolvedArgs.SecretBinds = secretBinds
	created.ResolvedArgs.ExposedSecrets = exposedSecrets
	created.ResolvedArgs.SSHKeys = sshKeys
	return created, nil
}

func (e *Engine) uploadStagedResources(ctx context.Context, h client.Host, sessionID string, res *StartSessionResources) ([]api.CopyInFile, []api.SeedRepoSpec, error) {
	uctx, ucancel := context.WithTimeout(e.clientCtx(ctx), 10*time.Minute)
	defer ucancel()
	sc, closer, err := client.OpenStageSFTP(uctx, h, sessionID)
	if err != nil {
		return nil, nil, err
	}
	copyFiles, err := client.UploadCopyIn(sc, res.CopyItems, res.CopyMax, client.DefaultCopyInMaxEntries)
	if err != nil {
		_ = closer.Close()
		if uctx.Err() != nil {
			return nil, nil, uctx.Err()
		}
		return nil, nil, err
	}
	seedSpecs, err := client.UploadSeedBundles(sc, res.Seeds)
	if err != nil {
		_ = closer.Close()
		if uctx.Err() != nil {
			return nil, nil, uctx.Err()
		}
		return nil, nil, err
	}
	if err := closer.Close(); err != nil {
		if uctx.Err() != nil {
			return nil, nil, uctx.Err()
		}
		return nil, nil, fmt.Errorf("close staging SFTP connection: %w", err)
	}
	if err := uctx.Err(); err != nil {
		return nil, nil, err
	}
	return copyFiles, seedSpecs, nil
}

func sessionAddress(hostName, sessionID string) string {
	if hostName != "" {
		return hostName + "/" + sessionID
	}
	return sessionID
}

func attachDeferredCleanupError(origErr error, hostName, sessionID string, cleanupErr error) error {
	ee := FromError(origErr)
	addr := sessionAddress(hostName, sessionID)
	msg := strings.TrimRight(strings.TrimSpace(ee.Message), ".")
	note := fmt.Sprintf("Staged session %s could not be removed (%v)", addr, cleanupErr)
	if msg == "" {
		msg = note
	} else {
		msg = msg + ". " + note
	}
	rmArg := "<host>/<session>"
	if (hostName == "" || client.ValidHostName(hostName)) && api.ValidSessionID(sessionID) {
		rmArg = client.ShellQuote(addr)
	}
	return &Error{
		Code:        ee.Code,
		Kind:        ee.Kind,
		Message:     msg,
		Try:         Try{Action: "rm", Args: []string{rmArg}},
		Suggestions: ee.Suggestions,
		Data:        ee.Data,
		Err:         errors.Join(origErr, cleanupErr),
	}
}

// SelectSeedSandboxFile returns the single .<name>/sandbox.toml found across
// seeded laptop repositories, refusing a start that would have to apply two.
func SelectSeedSandboxFile(seeds *client.PreparedSeeds) (*api.RepoSandboxFile, error) {
	if seeds == nil {
		return nil, nil
	}
	var chosen *api.RepoSandboxFile
	for _, item := range seeds.Items {
		if item.SandboxFile == nil {
			continue
		}
		if chosen != nil {
			rel := sandbox.RepoFileRel()
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("more than one seeded repository contains %s; a start can apply only one", rel),
				Hint: "Seed one repository with " + rel + " per session.",
				Code: api.CodeSandboxFileInvalid,
				Kind: client.KindRefused,
			}
		}
		chosen = item.SandboxFile
	}
	return chosen, nil
}

// SelectSeedSetupScripts returns the single repository's setup scripts found
// across seeded laptop repositories, refusing a start when more than one
// seeded repository defines executable setup scripts.
func SelectSeedSetupScripts(seeds *client.PreparedSeeds) (*api.RepoSetupScripts, error) {
	if seeds == nil {
		return nil, nil
	}
	var chosen *api.RepoSetupScripts
	for _, item := range seeds.Items {
		if item.SetupScripts == nil {
			continue
		}
		if !item.SetupScripts.HasSetup && !item.SetupScripts.HasResume && item.SetupScripts.ErrorCode == "" {
			continue
		}
		if chosen != nil {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("more than one seeded repository contains .%s/setup; a start can run only one", brand.Name),
				Hint: "Seed one repository with a setup script per session, or pass --no-setup-script.",
				Code: "setup_ambiguous",
				Kind: client.KindRefused,
			}
		}
		cp := *item.SetupScripts
		if len(seeds.Items) > 1 {
			cp.SeedName = item.Name
		}
		chosen = &cp
	}
	return chosen, nil
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
