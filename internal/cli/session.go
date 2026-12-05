package cli

import (
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

type newOpts struct {
	agent, dir, name, base, wallLevel, image, in, task, machine string
	preset, profile                                             string
	detach, rm, worktree, inline, setup, noSetup, mkdir, asJSON bool
	keepSystem, docker, downgrade, dryRun, allowWake            bool
	usedOldDir, usedOldSetup, usedOldNoSetup                    bool
	count                                                       int
	secrets, expose, allow, deny, sshKeys, need                 []string
	sets, mounts, includes                                      []string
	resources                                                   sessionResourceOpts
}

func newCmd() *cobra.Command {
	var o newOpts
	cmd := &cobra.Command{
		Use:   "new [<host>|auto|-] [-- <command>…]",
		Short: "Start a session on a host, and attach to it",
		Long: "Starts a session on a host and attaches to it. Pass a host name, auto to pick\n" +
			"the best host from live room, - for the host of the last attached session,\n" +
			"--machine <provider> to make a provider machine for this session alone, or\n" +
			"leave it out to use a matching sandbox.host rule (from --set, a profile or a\n" +
			"repository section), " + client.DefaultHostEnv() + ", the default set with `host default`,\n" +
			"or your only non-shared host. Put any command to run after --.",
		Example: "  " + brand.Name + " new --agent claude --dir ~/src/app\n" +
			"  " + brand.Name + " new auto --agent claude --dry-run\n" +
			"  " + brand.Name + " new auto --need arch=arm64,gpu --agent claude\n" +
			"  " + brand.Name + " new --machine e2b --agent claude\n" +
			"  " + brand.Name + " new my-vps --agent claude --dir ~/src/app\n" +
			"  " + brand.Name + " new - --agent claude\n" +
			"  " + brand.Name + " new my-vps --agent claude --wall process --dir ~/src/app\n" +
			"  " + brand.Name + " new my-vps --agent claude --dir ~/src/new-app --mkdir\n" +
			"  " + brand.Name + " new my-vps --agent claude --secret ANTHROPIC_API_KEY\n" +
			"  " + brand.Name + " new my-vps --agent claude --memory 6G --cpus 2\n" +
			"  " + brand.Name + " new my-vps --agent claude --seed . --copy ~/.claude/skills\n" +
			"  " + brand.Name + " new my-vps --seed . --rm -- make test\n" +
			"  " + brand.Name + " new my-vps --agent claude --count 4 --detach --json\n" +
			"  " + brand.Name + " new my-vps --detach -- htop\n" +
			"  " + brand.Name + " new my-vps --agent claude --detach --json",
		Args: newArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runNew(cmd, args, o)
		},
	}
	cmd.Flags().StringVarP(&o.agent, "agent", "a", "shell", "the agent: "+agentKinds())
	cmd.Flags().StringVarP(&o.dir, "dir", "C", "~", "the folder on the host")
	if oldNewShortDir != nil {
		addOldShortFlag(cmd, "dir", "old-dir", "d", &o.usedOldDir, oldNewShortDir)
	}
	cmd.Flags().BoolVar(&o.mkdir, "mkdir", false, "make the folder on the host if it does not exist, without asking")
	addName(cmd, &o.name, "a name for the session (default: the folder name)")
	addDetach(cmd, &o.detach, "start it without attaching")
	cmd.Flags().BoolVar(&o.rm, "rm", false, "remove the session when its program exits, unless commits are not pulled")
	addCount(cmd, &o.count, "start this many sessions, named <name>-1 to <name>-<n>")
	cmd.Flags().BoolVarP(&o.worktree, "worktree", "w", false, "give the session its own git worktree and branch")
	cmd.Flags().BoolVar(&o.inline, "inline", false, "start the agent in its inline mode, so your terminal keeps its scrollback (see agents.inline in config.toml)")
	cmd.Flags().StringVar(&o.base, "base", "", "the commit or branch the worktree starts from (default: HEAD)")
	addCPUs(cmd, &o.resources.cpus, 0, "cap the session's CPUs through systemd (default: sandbox.cpus in config.toml)")
	addMemory(cmd, &o.resources.memory, "", "cap the session's memory: auto, or a `size` such as 4G (default: sandbox.memory or sessions.memory_max in config.toml)")
	addMemoryMax(cmd, &o.resources.memoryMax, "cap the session's memory: auto, or a `size` such as 4G (default: sessions.memory_max in config.toml)")
	cmd.Flags().StringArrayVar(&o.resources.envFlags, "env", nil, "set a non-secret environment variable: K=V, or K to read from this laptop (repeatable)")
	cmd.Flags().StringArrayVar(&o.resources.envFiles, "env-file", nil, "read non-secret K=V or K environment variables from a file on this laptop (repeatable)")
	cmd.Flags().StringArrayVar(&o.resources.copyFlags, "copy", nil, "copy a file or folder from this laptop into the session over SFTP: <laptop>[:<guest>] (repeatable)")
	cmd.Flags().StringArrayVar(&o.resources.seedDirs, "seed", nil, "seed the session from a git repository on this laptop as a git bundle (repeatable)")
	cmd.Flags().BoolVar(&o.resources.seedDirty, "seed-dirty", false, "with --seed, include uncommitted changes and non-ignored untracked files as one commit")
	addSecret(cmd, &o.secrets, "pass a secret from config.toml's [secrets] to the session (repeatable, or comma-separated)")
	cmd.Flags().StringSliceVar(&o.expose, "expose", nil, "expose a secret from config.toml's [secrets] directly in a walled session's environment (repeatable, or comma-separated)")
	cmd.Flags().StringSliceVar(&o.sshKeys, "ssh-key", nil, "serve an SSH key from config.toml's [secrets] (kind = \"ssh-key\") in the sandbox's SSH agent (repeatable, or comma-separated)")
	cmd.Flags().BoolVar(&o.setup, "setup-script", false, "run the repository's setup script this time, whatever your answer for it")
	cmd.Flags().BoolVar(&o.noSetup, "no-setup-script", false, "do not run the repository's setup script this time")
	if oldNewSetup != nil {
		addOldFlag(cmd, "setup-script", "setup", &o.usedOldSetup, oldNewSetup)
	}
	if oldNewNoSetup != nil {
		addOldFlag(cmd, "no-setup-script", "no-setup", &o.usedOldNoSetup, oldNewNoSetup)
	}
	cmd.Flags().StringVar(&o.wallLevel, "wall", "", "sandbox wall level: auto, process, gvisor, microvm or none (default: sandbox.wall in config.toml)")
	cmd.Flags().BoolVar(&o.downgrade, "downgrade", false, "allow starting below the host's wall floor or without a sandbox (records a downgrade)")
	cmd.Flags().StringVar(&o.preset, "preset", "", "network preset: locked, balanced or open (default: sandbox.preset in config.toml)")
	addProfile(cmd, &o.profile, "policy profile from [profiles.<name>] in config.toml")
	cmd.Flags().StringSliceVar(&o.allow, "allow", nil, "allow a network destination for this session (repeatable, or comma-separated)")
	cmd.Flags().StringSliceVar(&o.deny, "deny", nil, "deny a network destination for this session (repeatable, or comma-separated)")
	cmd.Flags().StringArrayVar(&o.sets, "set", nil, "override any layer setting for this session, such as network.unknown=deny (repeatable)")
	cmd.Flags().StringArrayVar(&o.mounts, "mount", nil, "extra host folder mount for this session, as host:guest:ro or host:guest:rw (repeatable)")
	cmd.Flags().StringArrayVar(&o.includes, "include", nil, "repository file to copy into a clone at seed time (repeatable)")
	cmd.Flags().StringVar(&o.image, "image", "", "session image reference or digest (default: sandbox.image in config.toml)")
	cmd.Flags().BoolVar(&o.keepSystem, "keep-system", false, "keep microvm root filesystem changes across stops (default: reset)")
	cmd.Flags().BoolVar(&o.docker, "docker", false, "start the image's dockerd on first use inside a microvm (see sandbox.docker in config.toml)")
	addIn(cmd, &o.in, "start this session inside an existing session's sandbox")
	cmd.Flags().StringVar(&o.task, "task", "", "a short note describing the task for this session")
	cmd.Flags().StringArrayVar(&o.need, "need", nil, "placement requirement for new auto: feature name, arch=<arch> or tier=shared (repeatable or comma-separated)")
	addDryRun(cmd, &o.dryRun, "with new auto, show which host would be chosen and why without starting anything")
	cmd.Flags().BoolVar(&o.allowWake, "allow-wake", false, "with new auto, allow waking a stopped paid host without asking")
	cmd.Flags().StringVar(&o.machine, "machine", "", "make a provider machine for this session and destroy it at rm (e2b)")
	addJSON(cmd, &o.asJSON)
	return cmd
}

// newArgs checks the positional words of new: at most one host (or "auto" or "-")
// before any "--" (cli-spec 10.4, isolation-spec 14.10.1 and 14.14).
func newArgs(cmd *cobra.Command, args []string) error {
	before := len(args)
	if dash := cmd.ArgsLenAtDash(); dash >= 0 {
		before = dash
	}
	if before > 1 {
		hint := helpOf(cmd)
		if client.ValidHostName(args[0]) || args[0] == "-" || strings.EqualFold(args[0], client.HostAuto) {
			cand := brand.Name + " new " + shellWord(args[0]) + " -- " + joinWords(args[1:])
			if whole(cand) {
				hint = cand
			}
		}
		return &client.UserError{
			Msg:  "new takes one host. A command goes after --",
			Hint: hint,
			Code: "extra_argument",
			Kind: client.KindUsage,
		}
	}
	return nil
}

// agentKinds lists the agents for help text, from the agent table: "claude,
// codex, … or shell".
func agentKinds() string {
	all := agents.All()
	kinds := make([]string, 0, len(all))
	for _, a := range all {
		kinds = append(kinds, a.Kind)
	}
	if len(kinds) < 2 {
		return strings.Join(kinds, "")
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + " or " + kinds[len(kinds)-1]
}
