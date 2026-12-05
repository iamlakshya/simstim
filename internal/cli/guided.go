package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// The guided setup (decision 0020): where agents run, the host, the agent
// checklist, the installs, the logins, and the first session. The engine in
// internal/onboard makes the decisions; this file asks the questions on the
// terminal. The launcher drives the same engine.

type guideOpts struct {
	host, create, name      string
	agents                  []string
	agentsSet, yes, noLogin bool
	trusted, trustedSet     bool
}

func setupCmd() *cobra.Command {
	var o guideOpts
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Set up step by step: a host, its agents, and their logins",
		Long: "A guided setup. It asks where agents will run: a host in your SSH config, a local VM with Lima,\n" +
			"a Docker container, an E2B sandbox, or a server you will rent, which it walks you through.\n" +
			"It connects or creates the host, installs the agents you tick with their official installers,\n" +
			"and offers each agent's own login, each in a session you watch. Ctrl+C stops it at any step,\n" +
			"and it says what was done.\n\n" +
			"Without a terminal, name the host with --host or --create, and pass --yes.",
		Example: "  " + brand.Name + " setup\n" +
			"  " + brand.Name + " setup --host my-vps --agents claude,codex\n" +
			"  " + brand.Name + " setup --create lima --agents claude --yes --no-login",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o.agentsSet = cmd.Flags().Changed("agents")
			o.trustedSet = cmd.Flags().Changed("trusted")
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			g := newGuide(ioOf(cmd), o, onboard.System{Providers: providersOf(cmd)})
			g.p = prompts(cmd)
			g.p.log = g.log
			g.tty = g.p.on
			return g.run(ctx)
		},
	}
	f := cmd.Flags()
	addHostFlag(cmd, &o.host, "use this host: a saved host, a Host from your SSH config, or user@host")
	f.StringVar(&o.create, "create", "", "make a new host with a provider: lima, docker or e2b")
	addName(cmd, &o.name, "the host's name (default: from --host, or the provider's name)")
	f.StringSliceVar(&o.agents, "agents", nil, "the agents to install, such as claude,codex (none installs nothing)")
	addYes(cmd, &o.yes, "do not ask: install the helper, and only the agents in --agents")
	f.BoolVar(&o.noLogin, "no-login", false, "do not offer the agents' logins")
	f.BoolVar(&o.trusted, "trusted", false, "mark the host as trusted (you control root on it)")
	return cmd
}

// guide asks the setup's questions on a terminal and does what the answers
// say, through the engine.
type guide struct {
	in    io.Reader
	out   io.Writer
	tty   bool // a terminal on stdin and stdout: prompts and attach work
	local onboard.Local
	o     guideOpts
	// p builds the error of a question that input off leaves without an
	// answer, from the command line.
	p           *prompter
	log         *onboard.Log
	part        int
	readerStuck bool

	// session runs an install or a login in a session on a host, and
	// returns the session's ID and whether it ended; checks reads a host's
	// agent checks. Tests replace both.
	session func(ctx context.Context, h client.Host, a onboard.Action) (string, bool, error)
	checks  func(ctx context.Context, h client.Host) ([]api.AgentCheck, error)
}

func newGuide(ios *IOStreams, o guideOpts, local onboard.Local) *guide {
	if ios == nil {
		ios = SystemIOStreams()
	}
	tty := ios.AllTerminals()
	g := &guide{
		in:    ios.In,
		out:   ios.ErrOut,
		tty:   tty,
		local: local,
		o:     o,
		log:   &onboard.Log{},
		p:     &prompter{in: ios.In, out: ios.ErrOut, on: tty, path: brand.Name + " setup"},
	}
	g.session, g.checks = g.runSession, g.agentChecks
	return g
}

// run does the whole setup. After Ctrl+C it says what was done.
func (g *guide) run(ctx context.Context) error {
	err := g.all(ctx)
	if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled)) {
		return g.stopped(err)
	}
	return err
}

func (g *guide) all(ctx context.Context) error {
	if err := g.check(ctx); err != nil {
		return err
	}
	fmt.Fprintf(g.out, "Set up %s: a host, its agents, and their logins. Ctrl+C stops at any step, and says what was done.\n", brand.DisplayName)
	h, made, err := g.where(ctx)
	if err != nil {
		return err
	}
	if err := g.resolveTrust(ctx, &h, made); err != nil {
		return err
	}
	g.heading("Connect " + h.Name)
	consent := func(q string) (bool, error) {
		switch {
		case made:
			fmt.Fprintln(g.out, "Making the host counts as your yes.")
			return true, nil
		case g.o.yes:
			return true, nil
		}
		ok, err := g.yesNo(ctx, q, false)
		if err == nil && ctx.Err() != nil {
			// A Ctrl+C that came with the yes: install nothing.
			return false, ctx.Err()
		}
		return ok, err
	}
	pinOpts := client.PinOptions{
		AcceptFirstUse: g.o.yes || made,
		Interactive:    g.tty,
	}
	checks, prepOut, err := connectHostWithOptions(ctx, g.out, g.p, &h, pinOpts, hostAddOpts{
		installYes: g.o.yes || made,
	}, consent, g.log)
	if err != nil {
		return err
	}
	if made && g.local.PowersOffWhenIdle(h.Machine.Provider) {
		if out, err := g.local.SetIdle(ctx, h); err != nil {
			fmt.Fprintf(g.out, "  ✕ idle stop: %v\n", err)
		} else {
			fmt.Fprintf(g.out, "  ✓ idle stop: %s\n", client.CleanLine(out))
		}
	}
	report := onboard.HostAgents(h.Name, h.WallFloor, hostReportArch(h, prepOut), checks)
	if report.Walled {
		g.walledAgents(h, report)
		return nil
	}
	f := onboard.NewFlow(h.Name, checks, g.log)
	f.NoLogin = g.o.noLogin || !g.tty
	if err := g.agents(ctx, h, f); err != nil {
		return err
	}
	g.done(h, f)
	return nil
}

// resolveTrust sets h.Trusted from --trusted, or asks interactively when
// adding a new SSH host in a terminal.
func (g *guide) resolveTrust(ctx context.Context, h *client.Host, made bool) error {
	st := client.StoreFromContext(ctx)
	if g.o.trustedSet {
		h.Trusted = g.o.trusted
		if made {
			return st.SaveHost(ctx, *h)
		}
		return nil
	}
	if made || !g.tty || g.o.yes {
		return nil
	}
	_, exists, err := findSavedHost(st, h.Name)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	fmt.Fprintln(g.out)
	trusted, err := g.yesNo(ctx, "Do you control root on this host?", false)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	h.Trusted = trusted
	return nil
}

// check refuses flags that cannot work, before anything changes.
func (g *guide) check(ctx context.Context) error {
	if g.o.host != "" && g.o.create != "" {
		return &client.UserError{Msg: "--host and --create cannot go together", Hint: "Pass one of them.", Code: "flags_conflict", Kind: client.KindUsage}
	}
	if g.o.create != "" {
		if _, err := findProviderIn(appFromContext(ctx), g.o.create); err != nil {
			return err
		}
	}
	if g.o.agentsSet {
		if err := onboard.CheckAgents(strings.Join(g.o.agents, ",")); err != nil {
			return fromFlag(err, "agents")
		}
	}
	if !g.tty && (g.o.host == "" && g.o.create == "" || !g.o.yes) {
		// Input is off: the flags must answer every question (qSetup).
		var flags []string
		if g.o.host == "" && g.o.create == "" {
			flags = append(flags, "--host", "<host>")
		}
		if !g.o.yes {
			flags = append(flags, "--yes")
		}
		return g.p.needs(qSetup, "--host or --create, with --yes, to answer its questions", flags...)
	}
	return nil
}

// stopped says what was done before Ctrl+C.
// A stop while a machine is made says what became of the machine. Any other
// stop is a cancel, whose line lists what was done.
func (g *guide) stopped(err error) error {
	fmt.Fprintln(g.out)
	var ue *client.UserError
	if errors.As(err, &ue) && strings.HasPrefix(ue.Msg, "stopped") {
		return &client.UserError{Msg: "setup " + ue.Msg, Hint: brand.Name + " setup (it picks up what is already done)", Code: "cancelled", Kind: client.KindCancelled}
	}
	return cancelled(g.log.Lines()...)
}

// where asks where agents will run, and returns the host to connect. made
// is true when the setup made the machine, which counts as the user's yes
// to the helper.
func (g *guide) where(ctx context.Context) (h client.Host, made bool, err error) {
	switch {
	case g.o.host != "":
		h, err = g.namedHost(ctx, g.o.host)
		return h, false, err
	case g.o.create != "":
		h, err = g.create(ctx, g.o.create)
		return h, true, err
	}
	g.heading("Where will agents run?")
	for {
		places := g.local.Places()
		for i, p := range places {
			mark := "✓"
			if !p.Ready {
				mark = "✕"
			}
			fmt.Fprintf(g.out, "  %d  %-36s %s %s\n", i+1, p.Title, mark, p.Note)
		}
		fmt.Fprintln(g.out)
		i, _, err := g.pick(ctx, fmt.Sprintf("Pick one [1-%d]: ", len(places)), len(places), false)
		if err != nil {
			return client.Host{}, false, err
		}
		p, ok, err := g.ready(ctx, places[i-1])
		if err != nil {
			return client.Host{}, false, err
		}
		if !ok {
			fmt.Fprintln(g.out)
			continue
		}
		switch p.Kind {
		case onboard.SSH:
			h, err = g.sshHost(ctx, p)
		case onboard.Rent:
			h, err = g.rent(ctx)
		default:
			h, err = g.create(ctx, p.Kind)
			made = true
		}
		return h, made, err
	}
}

// ready shows how to make a place ready, and checks again when the user
// presses Enter. It returns false when the user picks another place.
func (g *guide) ready(ctx context.Context, p onboard.Place) (onboard.Place, bool, error) {
	for !p.Ready {
		fmt.Fprintf(g.out, "\n%s is not ready on this computer: %s. To make it ready:\n\n", p.Title, p.Note)
		g.steps(p.Steps)
		a, err := g.ask(ctx, "\nPress Enter to check again, or b to pick another place: ")
		if err != nil {
			return p, false, err
		}
		if strings.EqualFold(a, "b") {
			return p, false, nil
		}
		p, _ = onboard.FindPlace(g.local.Places(), p.Kind)
	}
	return p, true, nil
}

// findSavedHost looks up a saved host by name, treating only KindNotFound as
// absent so hosts.toml read or parse errors fail immediately.
func findSavedHost(st *client.Store, name string) (client.Host, bool, error) {
	h, err := st.FindHost(name)
	if err == nil {
		return h, true, nil
	}
	var ue *client.UserError
	if errors.As(err, &ue) && ue.Kind == client.KindNotFound {
		return client.Host{}, false, nil
	}
	return client.Host{}, false, err
}

// namedHost is the host --host names: a saved host, or a new one reached by
// an SSH target.
func (g *guide) namedHost(ctx context.Context, target string) (client.Host, error) {
	h, exists, err := findSavedHost(client.StoreFromContext(ctx), target)
	if err != nil {
		return client.Host{}, err
	}
	if exists {
		return h, nil
	}
	name := g.o.name
	if name == "" {
		name = onboard.NameFor(target)
	}
	return g.newHost(ctx, name, target)
}

// newHost checks a new host's name against the saved ones. A saved host
// with the same name and target is used as it is.
func (g *guide) newHost(ctx context.Context, name, target string) (client.Host, error) {
	if !client.ValidHostName(name) {
		return client.Host{}, &client.UserError{Msg: fmt.Sprintf("%q cannot name a host", name), Hint: "Use letters, digits, dots, dashes and underscores, with --name.", Code: "bad_name", Kind: client.KindUsage}
	}
	h, exists, err := findSavedHost(client.StoreFromContext(ctx), name)
	if err != nil {
		return client.Host{}, err
	}
	if exists {
		if h.SSH == target {
			return h, nil
		}
		return client.Host{}, &client.UserError{Msg: fmt.Sprintf("there is already a host called %s, reached by %s", name, h.Target()), Hint: brand.Name + " setup --host " + shellWord(target) + " --name <another-name>, or " + brand.Name + " setup --host " + shellWord(name), Code: "host_exists"}
	}
	return client.Host{Name: name, SSH: target}, nil
}

// sshHost asks which host in the SSH config, or for a user@host target.
func (g *guide) sshHost(ctx context.Context, p onboard.Place) (client.Host, error) {
	fmt.Fprintln(g.out)
	var target string
	if len(p.Hosts) > 0 {
		for i, h := range p.Hosts {
			fmt.Fprintf(g.out, "  %d  %s\n", i+1, h)
		}
		fmt.Fprintln(g.out)
		i, text, err := g.pick(ctx, "Pick a number, or type user@host: ", len(p.Hosts), true)
		if err != nil {
			return client.Host{}, err
		}
		target = text
		if i > 0 {
			target = p.Hosts[i-1]
		}
	}
	for target == "" {
		t, err := g.ask(ctx, "Type the SSH target, such as dev@203.0.113.10: ")
		if err != nil {
			return client.Host{}, err
		}
		target = t
	}
	name := g.o.name
	if name == "" {
		name = onboard.NameFor(target)
		if name != target {
			a, err := g.ask(ctx, fmt.Sprintf("A name for it [%s]: ", name))
			if err != nil {
				return client.Host{}, err
			}
			if a != "" {
				name = a
			}
		}
	}
	for {
		h, err := g.newHost(ctx, name, target)
		if err == nil || !g.tty {
			return h, err
		}
		msg, _ := errText(err)
		fmt.Fprintf(g.out, "%s.\n", sentenceCase(msg))
		if name, err = g.ask(ctx, "Another name: "); err != nil {
			return client.Host{}, err
		}
	}
}

// create makes a host with a provider.
func (g *guide) create(ctx context.Context, kind string) (client.Host, error) {
	name := g.o.name
	if name == "" {
		name = kind
		if g.tty && g.o.create == "" {
			a, err := g.ask(ctx, fmt.Sprintf("\nA name for the new host [%s]: ", kind))
			if err != nil {
				return client.Host{}, err
			}
			if a != "" {
				name = a
			}
		}
	}
	if err := ctx.Err(); err != nil {
		// A Ctrl+C that came with the last answer: make nothing.
		return client.Host{}, err
	}
	fmt.Fprintf(g.out, "\nCreating %s with %s…\n", name, kind)
	h, err := g.local.Create(ctx, kind, name, g.out)
	if err != nil {
		return client.Host{}, err
	}
	fmt.Fprintf(g.out, "  ✓ created the %s machine %s\n", h.Machine.Provider, h.Machine.ID)
	g.log.Add("made the %s machine %s, and saved the host %s (%s host rm %s --destroy deletes it)", h.Machine.Provider, h.Machine.ID, h.Name, brand.Name, shellWord(h.Name))
	return h, nil
}

// errText is an error's message, and its hint for a user error.
func errText(err error) (string, string) {
	var ue *client.UserError
	if errors.As(err, &ue) {
		return ue.Msg, ue.Hint
	}
	return err.Error(), ""
}
