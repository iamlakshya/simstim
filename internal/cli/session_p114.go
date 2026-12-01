package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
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

type preparedNewP114 = engine.StartSessionResources

func parseMemoryPairFlags(cmd *cobra.Command, memory, memoryMax string) (int64, bool, error) {
	hasMem := cmd != nil && cmd.Flags().Changed("memory")
	hasMax := cmd != nil && cmd.Flags().Changed("memory-max")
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
	if cmd == nil || !cmd.Flags().Changed("cpus") {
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
	memFlag, hasMemFlag, err := parseMemoryPairFlags(cmd, opts.memory, opts.memoryMax)
	if err != nil {
		return nil, err
	}
	cpusFlag, hasCPUsFlag, err := parseCPUsFlag(cmd, opts.cpus)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	return appFrom(cmd).engine.PrepareStartResources(ctx, h, settings, engine.StartResourceOptions{
		Dir:         dir,
		DirExplicit: cmd != nil && cmd.Flags().Changed("dir"),
		Worktree:    worktree,
		CPUs:        cpusFlag,
		CPUsSet:     hasCPUsFlag,
		Memory:      memFlag,
		MemorySet:   hasMemFlag,
		EnvFlags:    opts.envFlags,
		EnvFiles:    opts.envFiles,
		CopyFlags:   opts.copyFlags,
		SeedDirs:    opts.seedDirs,
		SeedDirty:   opts.seedDirty,
	}, sessionObserver(cmd))
}

func startNewWithP114(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs, prep *preparedNewP114) (*client.Session, error) {
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	res, err := appFrom(cmd).engine.StartWithResources(ctx, conn, h, a, prep, engine.StartSessionRequest{
		Interactive:     prompts(cmd).on,
		RuntimeManifest: runtimeManifestFunc,
		RememberSetup:   cliRememberSetup,
		RememberGrants:  cliRememberGrants,
	}, sessionObserver(cmd))
	if err != nil {
		if res != nil {
			return res.Session, err
		}
		return nil, err
	}
	return res.Session, nil
}

func selectSeedSandboxFile(seeds *client.PreparedSeeds) (*api.RepoSandboxFile, error) {
	return engine.SelectSeedSandboxFile(seeds)
}

func selectSeedSetupScripts(seeds *client.PreparedSeeds) (*api.RepoSetupScripts, error) {
	return engine.SelectSeedSetupScripts(seeds)
}

// resendPendingCopies re-uploads configured copy_in files and laptop-saved
// per-session --copy specs on attach when a boot-time restore ran without a
// laptop connected (spec 17.3, question 102). It never reads local paths from
// the remote host's response (G10).
func resendPendingCopies(ctx context.Context, conn *client.Conn, h client.Host, s *client.Session) error {
	if s == nil || !s.CopiesPending {
		return nil
	}
	settings := client.StoreFromContext(ctx).LoadSettings()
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
