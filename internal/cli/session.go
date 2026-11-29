package cli

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/tui"
)

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func termSize() (int, int) {
	c, r, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return 80, 24
	}
	return c, r
}

type newOpts struct {
	agent, dir, name, base, wallLevel, image, in, task          string
	preset, profile                                             string
	detach, rm, worktree, inline, setup, noSetup, mkdir, asJSON bool
	keepSystem, docker, downgrade, dryRun, allowWake            bool
	usedOldDir, usedOldSetup, usedOldNoSetup                    bool
	count                                                       int
	secrets, expose, allow, deny, sshKeys, need                 []string
	sets, mounts, includes                                      []string
	p114                                                        newP114Opts
}

func newCmd() *cobra.Command {
	var o newOpts
	cmd := &cobra.Command{
		Use:   "new [<host>|auto|-] [-- <command>…]",
		Short: "Start a session on a host, and attach to it",
		Long: "Starts a session on a host and attaches to it. Pass a host name, auto to pick\n" +
			"the best host from live room, - for the host of the last attached session, or\n" +
			"leave it out to use " + client.DefaultHostEnv() + ", the default set with `host default`,\n" +
			"or your only non-shared host. Put any command to run after --.",
		Example: "  " + brand.Name + " new --agent claude --dir ~/src/app\n" +
			"  " + brand.Name + " new auto --agent claude --dry-run\n" +
			"  " + brand.Name + " new auto --need arch=arm64,gpu --agent claude\n" +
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
	addCPUs(cmd, &o.p114.cpus, 0, "cap the session's CPUs through systemd (default: sandbox.cpus in config.toml)")
	addMemory(cmd, &o.p114.memory, "", "cap the session's memory: auto, or a `size` such as 4G (default: sandbox.memory or sessions.memory_max in config.toml)")
	addMemoryMax(cmd, &o.p114.memoryMax, "cap the session's memory: auto, or a `size` such as 4G (default: sessions.memory_max in config.toml)")
	cmd.Flags().StringArrayVar(&o.p114.envFlags, "env", nil, "set a non-secret environment variable: K=V, or K to read from this laptop (repeatable)")
	cmd.Flags().StringArrayVar(&o.p114.envFiles, "env-file", nil, "read non-secret K=V or K environment variables from a file on this laptop (repeatable)")
	cmd.Flags().StringArrayVar(&o.p114.copyFlags, "copy", nil, "copy a file or folder from this laptop into the session over SFTP: <laptop>[:<guest>] (repeatable)")
	cmd.Flags().StringArrayVar(&o.p114.seedDirs, "seed", nil, "seed the session from a git repository on this laptop as a git bundle (repeatable)")
	cmd.Flags().BoolVar(&o.p114.seedDirty, "seed-dirty", false, "with --seed, include uncommitted changes and non-ignored untracked files as one commit")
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

// listSessions asks a host for its sessions. Tests replace it.
var listSessions = func(ctx context.Context, conn *client.Conn) ([]client.Session, error) { return conn.Sessions(ctx) }

func renameCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "rename <host>/<session> <name>",
		Short:   "Rename a session",
		Example: "  " + brand.Name + " rename my-vps/auth-fix login-fix",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			want := strings.TrimSpace(args[1])
			if want == "" {
				return &client.UserError{Msg: "a name is needed", Hint: "Pass a non-empty name for the session.", Code: "bad_name", Kind: client.KindUsage}
			}
			if err := client.CheckSessionName(want); err != nil {
				return err
			}
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				if err := conn.RenameSession(ctx, s.ID, want); err != nil {
					return err
				}
				updated := *s
				updated.Name = want
				client.RememberSession(h.Name, updated)
				say(cmd, "Renamed %s to %s on %s.\n", shown(nameOf(*s)), shown(want), shown(h.Name))
				return nil
			})
		},
	}
}

type hostSessions struct {
	Host     string           `json:"host"`
	Sessions []client.Session `json:"sessions"`
	Error    string           `json:"error,omitempty"`
	// err is the error behind Error, and at is when the host's list arrived.
	err error
	at  time.Time
}

// rememberLists writes the lists of the hosts that answered to the session
// cache, each with the time when it arrived, so that the picker, the
// launcher and bare session addresses read them at once.
func rememberLists(results []hostSessions) {
	lists := map[string]client.HostList{}
	for _, r := range results {
		if r.err == nil {
			at := r.at
			if at.IsZero() {
				at = time.Now()
			}
			lists[r.Host] = client.HostList{Sessions: r.Sessions, At: at}
		}
	}
	client.RememberLists(lists)
}

// listAll asks every host for its sessions at once. Listing does not boot
// stopped VMs or resume paused sandboxes.
func listAll(ctx context.Context, hosts []client.Host) []hostSessions {
	results := make([]hostSessions, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].Host = h.Name
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			conn, err := client.Dial(client.WithoutWake(ctx), h, false)
			if err != nil {
				results[i].Error, results[i].err = err.Error(), err
				return
			}
			defer conn.Close()
			list, err := listSessions(ctx, conn)
			if err != nil {
				results[i].Error, results[i].err = err.Error(), err
			} else {
				results[i].at = time.Now()
			}
			results[i].Sessions = list
		}()
	}
	wg.Wait()
	for i := range results {
		if results[i].Sessions == nil {
			results[i].Sessions = []client.Session{} // a list in JSON, never null
		}
	}
	return results
}

// printSessions prints one line for each session, by host. The state column
// is as wide as its longest state, so a cause such as "(out of memory)"
// keeps the columns after it in line. What a host sent is cleaned first
// (api.CleanText). The JSON keeps the host's own values.
func printSessions(all []hostSessions) {
	results := make([]hostSessions, len(all))
	for i, r := range all {
		results[i] = hostSessions{Host: r.Host, Sessions: client.CleanSessions(r.Sessions), Error: client.CleanLine(r.Error)}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	stateW := 12
	wallW := 0
	for _, r := range results {
		for _, s := range r.Sessions {
			stateW = max(stateW, len([]rune(stateLabel(s))))
			if wl := lsWallLabel(s.Wall); wl != "" {
				wallW = max(wallW, len([]rune(wl)))
			}
		}
	}
	for _, r := range results {
		host := shown(r.Host)
		if r.Error != "" {
			fmt.Printf("%s  ◌ %s\n", host, shown(r.Error))
			continue
		}
		if len(r.Sessions) == 0 {
			fmt.Printf("%s  no sessions\n", host)
			continue
		}
		ordered, indented := groupSessionsForLS(r.Sessions)
		for i, s := range ordered {
			name := shown(s.Name)
			if indented[i] {
				name = "  " + name
			}
			extra := lsSessionExtra(s)
			if wallW > 0 {
				wl := lsWallLabel(s.Wall)
				if wl == "" {
					wl = "-"
				}
				fmt.Printf("%-14s %-10s %-20s %-9s %-*s %-*s %6s  %s%s\n", host, shown(s.ID), trunc(name, 20), shown(s.Agent), wallW, wl, stateW, stateLabel(s), age(s.CreatedAt), shown(s.Cwd), extra)
			} else {
				fmt.Printf("%-14s %-10s %-20s %-9s %-*s %6s  %s%s\n", host, shown(s.ID), trunc(name, 20), shown(s.Agent), stateW, stateLabel(s), age(s.CreatedAt), shown(s.Cwd), extra)
			}
		}
	}
}

func lsSessionExtra(s client.Session) string {
	var extras []string
	if s.ForkOf != "" {
		parent := s.ForkOfName
		if parent == "" {
			parent = s.ForkOf
		}
		extras = append(extras, "forked from "+shown(parent))
	}
	if s.CopiesPending {
		extras = append(extras, "copies not sent")
	}
	if s.Wall != nil && s.Wall.CheckpointsPaused != "" {
		extras = append(extras, "checkpoints paused: "+shown(s.Wall.CheckpointsPaused))
	} else if s.Wall != nil && s.Wall.Level == api.LevelMicroVM && s.Wall.CheckpointsOff != "" {
		extras = append(extras, "checkpoints: off, "+shown(s.Wall.CheckpointsOff))
	}
	extra := ""
	if len(extras) > 0 {
		extra = "  (" + strings.Join(extras, ", ") + ")"
	}
	if advs := client.SessionAdvisories(s); len(advs) > 0 {
		extra += "  exposed (" + client.AdvisoryIDs(advs) + ")"
	}
	return extra
}

func lsWallLabel(w *api.WallInfo) string {
	if !api.IsWalled(w) {
		return ""
	}
	lvl := shown(w.Level)
	if lvl == "" {
		return ""
	}
	if w.DowngradedFrom != "" {
		return "! " + lvl
	}
	return lvl
}

func groupSessionsForLS(list []client.Session) (ordered []client.Session, indented []bool) {
	byID := make(map[string]bool, len(list))
	children := map[string][]client.Session{}
	for _, s := range list {
		byID[s.ID] = true
	}
	for _, s := range list {
		if s.SandboxOf != "" && byID[s.SandboxOf] {
			children[s.SandboxOf] = append(children[s.SandboxOf], s)
		}
	}
	if len(children) == 0 {
		return list, make([]bool, len(list))
	}
	ordered = make([]client.Session, 0, len(list))
	indented = make([]bool, 0, len(list))
	for _, s := range list {
		if s.SandboxOf != "" && byID[s.SandboxOf] {
			continue
		}
		ordered = append(ordered, s)
		indented = append(indented, false)
		for _, ch := range children[s.ID] {
			ordered = append(ordered, ch)
			indented = append(indented, true)
		}
	}
	return ordered, indented
}

func lsCmd() *cobra.Command {
	var hostName string
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls [<host>]",
		Short:   "List sessions on every host, or on one",
		Example: "  " + brand.Name + " ls\n  " + brand.Name + " ls my-vps --json",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hosts, err := client.LoadHosts()
			if err != nil {
				return err
			}
			if len(args) == 1 || hostName != "" {
				h, err := lsHost(args, hostName)
				if err != nil {
					return err
				}
				hosts = []client.Host{h}
			}
			if len(hosts) == 0 {
				return &client.UserError{Msg: "no hosts yet", Hint: brand.Name + " host add <name>", Code: "no_hosts"}
			}
			results := listAll(cmd.Context(), hosts)
			rememberLists(results)
			if asJSON {
				return printJSON(mapHostSessionsList(results))
			}
			printSessions(results)
			return nil
		},
	}
	addHostFlag(cmd, &hostName, "only this host, as the argument does")
	addJSON(cmd, &asJSON)
	return cmd
}

// lsHost is the one host that ls lists: its argument, or --host, which
// stays as a kept alias. Two different hosts are a usage error.
func lsHost(args []string, flag string) (client.Host, error) {
	if len(args) == 1 && flag != "" && flag != args[0] {
		hint := brand.Name + " ls " + args[0]
		if !client.ValidHostName(args[0]) {
			hint = brand.Name + " host ls (lists the hosts)"
		}
		return client.Host{}, &client.UserError{Msg: fmt.Sprintf("ls got two hosts: %s and %s", args[0], flag),
			Hint: hint, Code: "two_hosts", Kind: client.KindUsage}
	}
	if len(args) == 1 {
		return client.FindHost(args[0])
	}
	h, err := client.FindHost(flag)
	return h, fromFlag(err, "host")
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func age(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func sendCmd() *cobra.Command {
	var noEnter bool
	cmd := &cobra.Command{
		Use:     "send <host>/<session> <text>",
		Short:   "Type text into a session without attaching, then press Enter",
		Example: "  " + brand.Name + " send my-vps/auth-fix \"run the tests and fix what fails\"",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				if err := conn.SendText(ctx, s.ID, args[1], !noEnter); err != nil {
					return err
				}
				say(cmd, "Sent to %s on %s.\n", shown(nameOf(*s)), shown(h.Name))
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&noEnter, "no-enter", false, "do not press Enter after the text")
	return cmd
}

func demoCmd() *cobra.Command {
	var empty bool
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Try the launcher with sample data (nothing connects anywhere)",
		Example: "  " + brand.Name + " demo\n" +
			"  " + brand.Name + " demo --empty   # as on the first run",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkLauncher(cmd, "the demo", brand.Name+" demo (run it at a terminal with input on)"); err != nil {
				return err
			}
			return tui.RunDemo(cmd.Context(), empty)
		},
	}
	cmd.Flags().BoolVar(&empty, "empty", false, "start with no hosts, as on the first run")
	return cmd
}

// agentKinds lists the agents for help text, from the agent table: "claude,
// codex, … or shell".
func agentKinds() string {
	kinds := make([]string, 0, len(agents.Table))
	for _, a := range agents.Table {
		kinds = append(kinds, a.Kind)
	}
	if len(kinds) < 2 {
		return strings.Join(kinds, "")
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + " or " + kinds[len(kinds)-1]
}
