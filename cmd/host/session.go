package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
)

func runLs(args []string) error {
	flags, err := parseFlagsOnly("ls", args, fmt.Sprintf("run %s ls [--json]", brand.HostBinary), "--json")
	if err != nil {
		return err
	}
	list, err := host.List()
	if err != nil {
		return err
	}
	if flags["--json"] {
		return printJSON(list)
	}
	for _, s := range list {
		fmt.Printf("%-10s %-20s %-9s %-12s %s\n", s.ID, s.Name, s.Agent, s.State, s.Cwd)
	}
	return nil
}

func runNew(args []string) error {
	a, err := newArgs(args)
	if err != nil {
		return err
	}
	info, err := host.New(a)
	if err != nil {
		return err
	}
	return printJSON(info)
}

// newArgs reads the arguments of `new`, with the terminal from this
// process's environment.
func newArgs(args []string) (host.NewArgs, error) {
	a := host.NewArgs{Term: os.Getenv("TERM"), ColorTerm: os.Getenv("COLORTERM"),
		TermProgram: os.Getenv("TERM_PROGRAM"), TermProgramVersion: os.Getenv("TERM_PROGRAM_VERSION")}
	hint := fmt.Sprintf("run %s new [--agent a] [--dir d [--mkdir]] [--name n] [--wall level] [--memory-max size] [-- argv…]", brand.HostBinary)

	flagArgs := args
	if sep := slices.Index(args, "--"); sep >= 0 {
		flagArgs = args[:sep]
		a.Argv = args[sep+1:]
	}

	fs := flag.NewFlagSet("new", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		setupFlag   bool
		noSetupFlag bool
		memMax      string
		memMaxSet   bool
	)
	fs.StringVar(&a.Agent, "agent", "", "")
	fs.StringVar(&a.Cwd, "dir", "", "")
	fs.BoolVar(&a.MakeFolder, "mkdir", false, "")
	fs.StringVar(&a.Name, "name", "", "")
	fs.StringVar(&a.Wall, "wall", "", "")
	fs.BoolVar(&setupFlag, "setup", false, "")
	fs.BoolVar(&noSetupFlag, "no-setup", false, "")
	fs.Func("memory-max", "", func(v string) error {
		memMax = v
		memMaxSet = true
		return nil
	})
	if err := fs.Parse(flagArgs); err != nil {
		return a, host.UserError("usage", "new: "+err.Error(), hint)
	}
	if fs.NArg() > 0 {
		return a, host.UserError("usage", fmt.Sprintf("new: unexpected argument %q (pass command arguments after --)", fs.Arg(0)), hint)
	}
	if setupFlag && noSetupFlag {
		return a, host.UserError("usage", "new: --setup and --no-setup cannot be combined", hint)
	}
	if setupFlag {
		a.Setup = api.SetupRun
	} else if noSetupFlag {
		a.Setup = api.SetupSkip
	}
	if memMaxSet {
		n, err := api.ParseMemoryMax(memMax)
		if err != nil {
			return a, host.UserError("memory_max", "--memory-max: "+err.Error(), "Pass auto, or a size of 256M or more: "+api.MemorySizes+".")
		}
		a.MemoryMax = n
	}
	return a, nil
}

func runStop(args []string) error {
	hint := fmt.Sprintf("run %s stop <id> [--keep-memory] [--json]", brand.HostBinary)
	asJSON := false
	keepMemory := false
	var id string
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--keep-memory":
			keepMemory = true
		default:
			if strings.HasPrefix(a, "-") {
				return host.UserError("usage", fmt.Sprintf("unknown flag %q", a), hint)
			}
			if id != "" {
				return host.UserError("usage", fmt.Sprintf("usage: %s stop <id> [--keep-memory] [--json]", brand.HostBinary), hint)
			}
			id = a
		}
	}
	if id == "" {
		return host.UserError("usage", fmt.Sprintf("usage: %s stop <id> [--keep-memory] [--json]", brand.HostBinary), hint)
	}
	res, err := host.Stop(api.StopArgs{ID: id, KeepMemory: keepMemory})
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	switch {
	case res.AlreadyStopped && res.MemoryKept:
		fmt.Printf("%s (%s) is already stopped with memory kept\n", res.Session.Name, res.Session.ID)
	case res.AlreadyStopped:
		fmt.Printf("%s (%s) is already stopped\n", res.Session.Name, res.Session.ID)
	case res.MemoryKept:
		fmt.Printf("stopped %s (%s) with memory kept\n", res.Session.Name, res.Session.ID)
	case res.MemoryDiscarded:
		fmt.Printf("discarded saved memory for %s (%s)\n", res.Session.Name, res.Session.ID)
	default:
		fmt.Printf("stopped %s (%s)\n", res.Session.Name, res.Session.ID)
	}
	return nil
}

func runRm(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return host.UserError("usage", fmt.Sprintf("usage: %s rm <id>", brand.HostBinary), fmt.Sprintf("pass a session ID from %s ls", brand.HostBinary))
	}
	res, err := host.Delete(args[0])
	if err != nil {
		return err
	}
	if res.Worktree != "" {
		fmt.Println(res.Worktree)
		if res.WorktreeHint != "" {
			fmt.Printf("\nTry: %s\n", res.WorktreeHint)
		}
	}
	return nil
}

func runRestore(args []string) error {
	flags, err := parseFlagsOnly("restore", args, fmt.Sprintf("run %s restore [--all] [--json]", brand.HostBinary), "--all", "--json")
	if err != nil {
		return err
	}
	// Restore starts sessions again: not from inside a session.
	if err := host.CheckCaller(); err != nil {
		return err
	}
	res := host.Restore(flags["--all"])
	if flags["--json"] {
		return printJSON(res)
	}
	for _, r := range res {
		fmt.Print(r.Text())
	}
	return nil
}

func runPrune(args []string) error {
	if _, err := parseFlagsOnly("prune", args, fmt.Sprintf("run %s prune", brand.HostBinary)); err != nil {
		return err
	}
	removed, err := host.Prune()
	if err != nil {
		return err
	}
	removedImages, imgErr := host.PruneImages()
	if imgErr != nil {
		return imgErr
	}
	removedRuntime, rtErr := host.PruneRuntime(context.Background())
	if rtErr != nil {
		return rtErr
	}
	fmt.Printf("removed %d old helper versions, %d unused images and %d old runtime files\n", len(removed), len(removedImages), len(removedRuntime))
	return nil
}
