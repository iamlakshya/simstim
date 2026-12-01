package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type sessionResourceOpts struct {
	cpus      int
	memory    string
	memoryMax string
	envFlags  []string
	envFiles  []string
	copyFlags []string
	seedDirs  []string
	seedDirty bool
}

type preparedSessionResources = engine.StartSessionResources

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

func prepareSessionResources(cmd *cobra.Command, h client.Host, settings client.Settings, dir string, worktree bool, opts sessionResourceOpts) (*preparedSessionResources, error) {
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

func startSessionWithResources(cmd *cobra.Command, conn *client.Conn, h client.Host, a client.NewArgs, prep *preparedSessionResources) (*client.Session, error) {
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

// resendPendingCopies delegates pending laptop copy-in restoration to Engine
// and prints any cross-machine warning on the command's error stream.
func resendPendingCopies(ctx context.Context, conn *client.Conn, h client.Host, s *client.Session) error {
	warn, err := appFromContext(ctx).engine.ResendPendingCopies(ctx, conn, h, s)
	if warn != "" {
		fmt.Fprintln(ioFrom(ctx).ErrOut, warn)
	}
	return err
}
