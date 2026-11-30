package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

type newP114Opts struct {
	cpus      int
	memory    string
	memoryMax string
	envFlags  []string
	envFiles  []string
	copyFlags []string
	seedDirs  []string
	seedDirty bool
}

type preparedNewP114 struct {
	cpus          int
	memMax        int64
	diskMax       int64
	checkpoints   *int
	idleStop      string
	copyMax       int64
	maxRun        time.Duration
	env           map[string]string
	copyItems     []client.CopyInItem
	cliCopySpecs  []string
	seeds         *client.PreparedSeeds
	seedWorkspace bool
	defaultName   string
}

func (p *preparedNewP114) cleanup() {
	if p != nil && p.seeds != nil {
		p.seeds.Cleanup()
	}
}

func (p *preparedNewP114) needsStaging() bool {
	return len(p.copyItems) > 0 || (p.seeds != nil && len(p.seeds.Items) > 0)
}

func parseMemoryPairFlags(cmd *cobra.Command, memory, memoryMax string) (int64, bool, error) {
	hasMem := cmd.Flags().Changed("memory")
	hasMax := cmd.Flags().Changed("memory-max")
	if hasMem && hasMax {
		return 0, false, &client.UserError{
			Msg:  "--memory and --memory-max cannot go together",
			Hint: "Pass one of them, for example --memory 4G.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if hasMem {
		n, err := client.ParseMemoryFlagNamed("--memory", memory)
		return n, true, err
	}
	if hasMax {
		n, err := client.ParseMemoryFlag(memoryMax)
		return n, true, err
	}
	return 0, false, nil
}

func parseCPUsFlag(cmd *cobra.Command, cpus int) (int, bool, error) {
	if !cmd.Flags().Changed("cpus") {
		return 0, false, nil
	}
	if cpus <= 0 {
		return 0, false, &client.UserError{
			Msg:  fmt.Sprintf("--cpus: %d is not a positive whole number", cpus),
			Hint: "Pass a positive number of CPUs, such as --cpus 2.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return cpus, true, nil
}

func prepareNewP114(cmd *cobra.Command, h client.Host, settings client.Settings, dir string, worktree bool, opts newP114Opts) (*preparedNewP114, error) {
	if opts.seedDirty && len(opts.seedDirs) == 0 {
		return nil, &client.UserError{
			Msg:  "--seed-dirty needs --seed",
			Hint: brand.Name + " new " + h.Name + " --seed . --seed-dirty",
			Code: "bad_flag",
			Kind: client.KindUsage,
		}
	}
	if len(opts.seedDirs) > 0 && worktree {
		return nil, &client.UserError{
			Msg:  "--seed and --worktree cannot go together",
			Hint: "Use --seed alone to clone from this laptop, or --worktree for a repository already on the host.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	memFlag, hasMemFlag, err := parseMemoryPairFlags(cmd, opts.memory, opts.memoryMax)
	if err != nil {
		return nil, err
	}
	cpusFlag, hasCPUsFlag, err := parseCPUsFlag(cmd, opts.cpus)
	if err != nil {
		return nil, err
	}

	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return nil, err
	}
	prep := &preparedNewP114{
		cpus:        sizes.CPUs,
		memMax:      sizes.Memory,
		diskMax:     sizes.DiskMax,
		checkpoints: cloneIntPtr(sizes.Checkpoints),
		idleStop:    sizes.IdleStop,
		copyMax:     sizes.CopyMax,
		maxRun:      sizes.MaxRun,
	}
	if hasCPUsFlag {
		prep.cpus = cpusFlag
	}
	if hasMemFlag {
		prep.memMax = memFlag
	}

	env, err := client.ResolveEnv(settings, h, opts.envFiles, opts.envFlags, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	prep.env = env

	copyItems, cliCopySpecs, err := prepareCopyInItems(settings, h, opts.copyFlags, sizes.CopyMax)
	if err != nil {
		return nil, err
	}
	prep.copyItems = copyItems
	prep.cliCopySpecs = cliCopySpecs

	if len(opts.seedDirs) > 0 {
		explicitDir := ""
		if cmd.Flags().Changed("dir") {
			explicitDir = dir
		}
		errOut := ioOf(cmd).ErrOut
		seeds, err := client.PrepareSeeds(cmd.Context(), opts.seedDirs, explicitDir, opts.seedDirty, sizes.SeedMax, func(ev client.SeedProgress) {
			if ev.Kind == client.SeedProgressUntracked && len(ev.Files) > 0 {
				fmt.Fprintf(errOut, "Sending %d untracked file(s) from %s:\n", len(ev.Files), ev.Repo)
				for _, rel := range ev.Files {
					fmt.Fprintf(errOut, "  + %s\n", client.CleanLine(rel))
				}
			}
		})
		if err != nil {
			return nil, err
		}
		prep.seeds = seeds
		if !cmd.Flags().Changed("dir") {
			prep.seedWorkspace = true
			if len(seeds.Items) == 1 {
				prep.defaultName = seeds.Items[0].Name
			}
		}
	}
	return prep, nil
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

func startNewWithP114(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs, prep *preparedNewP114) (*client.Session, error) {
	a.HostName = h.Name
	if a.In != "" || prep == nil {
		return startSession(cmd, conn, h, a)
	}
	a.CPUs = prep.cpus
	a.DiskMax = prep.diskMax
	a.Checkpoints = cloneIntPtr(prep.checkpoints)
	a.IdleStop = prep.idleStop
	a.Env = prep.env
	if prep.memMax != 0 {
		a.MemoryMax = prep.memMax
	}
	if prep.maxRun > 0 {
		secs := int64(prep.maxRun / time.Second)
		if secs < 1 {
			secs = 1
		}
		a.MaxRunSeconds = secs
	}
	if !prep.needsStaging() {
		return startSession(cmd, conn, h, a)
	}
	if !conn.HasFeature(api.FeatureSFTP) || !conn.HasFeature(api.FeatureSeed) {
		return nil, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for --copy and --seed",
			Hint: brand.Name + " host add " + h.Name + " (updates the helper)",
			Code: "helper_old",
		}
	}
	if err := conn.RequireSSHKeys(a); err != nil {
		return nil, err
	}
	secrets := a.Secrets
	secretBinds := a.SecretBinds
	exposedSecrets := a.ExposedSecrets
	sshKeys := a.SSHKeys
	a.Secrets = nil
	a.SecretBinds = nil
	a.ExposedSecrets = nil
	a.SSHKeys = nil
	a.DeferStart = true
	a.CopyIn = client.ToAPICopyInSpecs(prep.copyItems)
	if prep.seedWorkspace {
		a.SeedWorkspace = true
		a.Cwd = ""
		if a.Name == "" && prep.defaultName != "" {
			a.Name = prep.defaultName
		}
	}
	if a.Repo == "" && prep.seeds != nil && len(prep.seeds.Items) == 1 && prep.seeds.Items[0].Origin != "" {
		a.Repo = client.NormalizeRepoOrigin(prep.seeds.Items[0].Origin)
	}
	seedSandboxFile, err := selectSeedSandboxFile(prep.seeds)
	if err != nil {
		return nil, err
	}
	a.RepoSandboxFile = seedSandboxFile
	if a.Setup != api.SetupSkip {
		seedSetup, err := selectSeedSetupScripts(prep.seeds)
		if err != nil {
			return nil, err
		}
		a.RepoSetup = seedSetup
	}
	s, err := startSession(cmd, conn, h, a)
	if err != nil {
		return nil, err
	}
	cleanupDeferred := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 15*time.Second)
		defer cancel()
		_, _ = conn.Delete(cctx, s.ID)
	}

	uctx, ucancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
	defer ucancel()
	sc, closer, err := client.OpenStageSFTP(uctx, h, s.ID)
	if err != nil {
		cleanupDeferred()
		return nil, err
	}
	copyFiles, err := client.UploadCopyIn(sc, prep.copyItems, prep.copyMax, client.DefaultCopyInMaxEntries)
	if err != nil {
		_ = closer.Close()
		cleanupDeferred()
		return nil, err
	}
	seedSpecs, err := client.UploadSeedBundles(sc, prep.seeds)
	if err != nil {
		_ = closer.Close()
		cleanupDeferred()
		return nil, err
	}
	if err := closer.Close(); err != nil {
		cleanupDeferred()
		return nil, fmt.Errorf("close staging SFTP connection: %w", err)
	}

	sctx, scancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
	defer scancel()
	started, err := conn.StartDeferred(sctx, api.SessionStartArgs{
		ID:             s.ID,
		CopyFiles:      copyFiles,
		Seeds:          seedSpecs,
		Secrets:        secrets,
		SecretBinds:    secretBinds,
		ExposedSecrets: exposedSecrets,
		SSHKeys:        sshKeys,
	})
	if err != nil {
		cleanupDeferred()
		return nil, err
	}
	if len(prep.cliCopySpecs) > 0 {
		_ = client.RememberCopyIn(h.Name, started.ID, prep.cliCopySpecs)
	}
	if len(s.Notes) > 0 {
		started.Notes = append(slices.Clone(s.Notes), started.Notes...)
	}
	return started, nil
}

// selectSeedSandboxFile returns the single .<name>/sandbox.toml found across
// seeded laptop repositories, refusing a start that would have to apply two.
func selectSeedSandboxFile(seeds *client.PreparedSeeds) (*api.RepoSandboxFile, error) {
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

// selectSeedSetupScripts returns the single repository's setup scripts found
// across seeded laptop repositories, refusing a start when more than one
// seeded repository defines executable setup scripts.
func selectSeedSetupScripts(seeds *client.PreparedSeeds) (*api.RepoSetupScripts, error) {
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

// resendPendingCopies re-uploads configured copy_in files and laptop-saved
// per-session --copy specs on attach when a boot-time restore ran without a
// laptop connected (spec 17.3, question 102). It never reads local paths from
// the remote host's response (G10).
func resendPendingCopies(ctx context.Context, conn *client.Conn, h client.Host, s *client.Session) error {
	if s == nil || !s.CopiesPending {
		return nil
	}
	settings := client.LoadSettings()
	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return err
	}
	var laptopSpecs []string
	laptopSpecs = append(laptopSpecs, settings.Sandbox.CopyIn...)
	if h.Sandbox != nil {
		laptopSpecs = append(laptopSpecs, h.Sandbox.CopyIn...)
	}
	laptopSpecs = append(laptopSpecs, client.SavedCopyIn(h.Name, s.ID)...)
	items, err := client.ParseCopyInSpecs(laptopSpecs, "")
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Fprintf(ioFrom(ctx).ErrOut, "Warning: %s on %s has pending laptop files from another machine; they were not re-sent.\n",
			client.CleanLine(s.Name), client.CleanLine(h.Name))
		return nil
	}
	if err := client.ValidateCopyIn(items, sizes.CopyMax, client.DefaultCopyInMaxEntries); err != nil {
		return err
	}
	sc, closer, err := client.OpenStageSFTP(ctx, h, s.ID)
	if err != nil {
		return err
	}
	copyFiles, err := client.UploadCopyIn(sc, items, sizes.CopyMax, client.DefaultCopyInMaxEntries)
	closeErr := closer.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return fmt.Errorf("close staging SFTP connection: %w", closeErr)
	}
	return conn.ApplyCopyIn(ctx, api.CopyApplyArgs{ID: s.ID, CopyFiles: copyFiles})
}

func fetchNewSecretsAndSSHKeys(
	ctx context.Context,
	cmd *cobra.Command,
	settings client.Settings,
	h *client.Host,
	conn *client.Conn,
	wl, inSession string,
	secretNames, cliSSHKeys []string,
) ([]string, map[string]api.Secret, error) {
	var sshKeyNames []string
	if inSession == "" {
		walled := wl != "" && wl != "none"
		if !walled && len(cliSSHKeys) > 0 {
			return nil, nil, &client.UserError{
				Msg:  "--ssh-key requires a walled session",
				Hint: "Pass --wall process (or gvisor) to start a sandboxed session.",
				Code: "ssh_key_wall",
				Kind: client.KindUsage,
			}
		}
		if walled {
			var hostKeys []string
			if h.Sandbox != nil {
				hostKeys = h.Sandbox.SSHKeys
			}
			var err error
			sshKeyNames, err = client.MergeSSHKeyLayers(settings.Sandbox.SSHKeys, hostKeys, cliSSHKeys)
			if err != nil {
				return nil, nil, err
			}
			if err := client.ValidateSSHKeyNames(settings, sshKeyNames); err != nil {
				return nil, nil, err
			}
		}
	}
	fetchNames := append(append([]string(nil), secretNames...), sshKeyNames...)
	if err := ensureSecretGrant(ctx, cmd, settings, h, fetchNames, conn); err != nil {
		return nil, nil, err
	}
	values, err := client.FetchSecrets(ctx, settings, fetchNames, secretTerminal(cmd))
	if err != nil {
		return nil, nil, err
	}
	for _, k := range sshKeyNames {
		if err := client.ValidateSSHKeyMaterial(k, values[k]); err != nil {
			clear(values)
			return nil, nil, err
		}
	}
	return sshKeyNames, values, nil
}
