package cli

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// walledAgents prints the pinned agent releases available on a walled host and
// finishes setup without offering unwalled host installers.
func (g *guide) walledAgents(h client.Host, report onboard.HostAgentsReport) {
	g.heading("Agents on " + h.Name)
	fmt.Fprintf(g.out, "Walled sessions (floor: %s) run pinned releases automatically; no host install is needed.\n", report.Floor)
	if g.o.agentsSet {
		fmt.Fprintf(g.out, "Note: --agents installs host binaries only for unwalled (--wall none) sessions; use `%s agents install <agent> %s` if you need one.\n", brand.Name, shellWord(h.Name))
	}
	fmt.Fprintln(g.out)
	printAgentLines(g.out, report.Lines)
	fmt.Fprintf(g.out, "\nDone. %s is ready. Floor: %s.\n", h.Name, report.Floor)
	fmt.Fprintf(g.out, "\nStart your first session:\n\n    %s\n\nOr run `%s` to open the launcher.\n", report.FirstSession(h.Name), brand.Name)
}

// agents shows the checklist, installs the ticked agents one after
// another, then offers each login, unless the flow leaves logins out.
func (g *guide) agents(ctx context.Context, h client.Host, f *onboard.Flow) error {
	g.heading("Agents on " + h.Name)
	if err := g.checklist(ctx, f); err != nil {
		return err
	}
	f.Start()
	for {
		a := f.Next()
		if a.Kind != onboard.ActInstall && a.Kind != onboard.ActLogin {
			return nil
		}
		if g.tty && g.terminalBusy() {
			f.Stop()
			return &client.UserError{
				Msg:  "the terminal's reader from the last session is still running",
				Hint: brand.Name + " setup --host " + shellWord(h.Name) + " (continues setup in a new command)",
				Code: "terminal_busy",
			}
		}
		var err error
		switch a.Kind {
		case onboard.ActInstall:
			err = g.install(ctx, h, f, a)
		case onboard.ActLogin:
			err = g.login(ctx, h, f, a)
		default:
			return nil
		}
		if err != nil {
			f.Stop()
			return err
		}
	}
}

func (g *guide) terminalBusy() bool {
	if g.readerStuck {
		return true
	}
	if f, ok := g.in.(*os.File); ok {
		return keyread.CheckStuck(f) != nil
	}
	return false
}

// checklist shows every agent with an installer, ticks what --agents names,
// or asks which to install.
func (g *guide) checklist(ctx context.Context, f *onboard.Flow) error {
	if g.o.agentsSet {
		if err := f.Choose(strings.Join(g.o.agents, ",")); err != nil {
			return err
		}
	}
	g.printChecklist(f)
	if !g.o.agentsSet && g.tty && !g.o.yes {
		if err := g.askChecklist(ctx, f); err != nil {
			return err
		}
	}
	var names []string
	for _, a := range f.Chosen() {
		names = append(names, a.Title)
	}
	if len(names) == 0 {
		fmt.Fprintln(g.out, "Nothing to install.")
	} else {
		fmt.Fprintf(g.out, "To install: %s.\n", strings.Join(names, ", "))
	}
	return nil
}

func (g *guide) printChecklist(f *onboard.Flow) {
	folded := false
	for i, it := range f.Items {
		if it.BestEffort() && !folded {
			folded = true
			fmt.Fprintln(g.out, "  Best effort, kept working by contributors:")
		}
		tick := "[ ]"
		if it.Chosen {
			tick = "[x]"
		}
		fmt.Fprintf(g.out, "  %2d  %s %-16s %s\n", i+1, tick, it.Agent.Title, it.State())
	}
	fmt.Fprintln(g.out)
}

// askChecklist reads the numbers to tick, again until they are all good.
func (g *guide) askChecklist(ctx context.Context, f *onboard.Flow) error {
	for {
		a, err := g.ask(ctx, "Type the numbers to install, such as 2 3, or press Enter for none: ")
		if err != nil {
			return err
		}
		var picks []int
		bad := ""
		for _, w := range strings.FieldsFunc(a, func(r rune) bool { return r == ' ' || r == ',' }) {
			n, err := strconv.Atoi(w)
			if err != nil || n < 1 || n > len(f.Items) {
				bad = w
				break
			}
			picks = append(picks, n-1)
		}
		if bad != "" {
			fmt.Fprintf(g.out, "%q is not a number from 1 to %d.\n", bad, len(f.Items))
			continue
		}
		for _, i := range picks {
			if !f.Items[i].Chosen {
				f.Toggle(i)
			}
		}
		return nil
	}
}

// install runs one agent's official installer in a session, then checks
// the host again.
func (g *guide) install(ctx context.Context, h client.Host, f *onboard.Flow, a onboard.Action) error {
	if a.N == 1 {
		g.heading("Install")
	}
	fmt.Fprintf(g.out, "%s (%d of %d), with its vendor's installer, from %s:\n\n    %s\n\n", a.Agent.Title, a.N, a.Of, a.Agent.Setup.Source, a.Agent.Setup.Install)
	return g.inSession(ctx, h, f, a)
}

// login offers an agent's own login in a session. The product never sees
// it.
func (g *guide) login(ctx context.Context, h client.Host, f *onboard.Flow, a onboard.Action) error {
	if a.N == 1 {
		g.heading("Log in")
		fmt.Fprintf(g.out, "Each agent logs in its own way, in a session on %s. %s never sees the login.\n\n", h.Name, brand.DisplayName)
	}
	fmt.Fprintf(g.out, "%s is not logged in. Its login:\n\n    %s\n\n", a.Agent.Title, a.Agent.Setup.Login)
	ok, err := g.yesNo(ctx, "Log in now?", true)
	if err != nil {
		return err
	}
	if !ok {
		f.Skip(a)
		fmt.Fprintf(g.out, "Skipped. Later: %s\n", onboard.LoginCommand(h.Name, a.Agent))
		return nil
	}
	return g.inSession(ctx, h, f, a)
}

// inSession runs an install or a login, checks the host again, and says
// how it went.
func (g *guide) inSession(ctx context.Context, h client.Host, f *onboard.Flow, a onboard.Action) error {
	if err := ctx.Err(); err != nil {
		// A Ctrl+C that came with the last answer: start nothing.
		return err
	}
	if g.tty {
		detachKey := strings.TrimSpace(client.StoreFromContext(ctx).LoadSettings().Attach.DetachKey)
		if detachKey == "" {
			detachKey = `ctrl+\`
		}
		fmt.Fprintf(g.out, "It runs in the session %s on %s. Answer it there; %s leaves it running.\n", a.Args.Name, h.Name, detachKey)
	}
	id, ended, err := g.session(ctx, h, a)
	if err != nil {
		return err
	}
	checks, err := g.checks(ctx, h)
	if err != nil {
		return err
	}
	a.Session = id
	f.Done(a, checks, ended)
	fmt.Fprintln(g.out)
	printLine(g.out, f.Line(a.Agent.Kind))
	return nil
}

// done sums up, and gives the command for the first session.
func (g *guide) done(h client.Host, f *onboard.Flow) {
	fmt.Fprintf(g.out, "\nDone. %s is ready.\n\n", h.Name)
	printAgentLines(g.out, f.Summary())
	fmt.Fprintf(g.out, "\nStart your first session:\n\n    %s\n\nOr run `%s` to open the launcher.\n", f.FirstSession(), brand.Name)
}

// runSession starts an install or a login in a session on h through
// engine.StartUnwalledSession. On a terminal it attaches; without one, it
// waits for the session to end. It returns the session's ID, and whether the
// session ended.
func (g *guide) runSession(ctx context.Context, h client.Host, a onboard.Action) (string, bool, error) {
	res, err := appFromContext(ctx).engine.StartUnwalledSession(ctx, engine.UnwalledSessionRequest{
		Host:            h,
		DialInteractive: true,
		Args:            a.Args,
		Terminal:        terminalInfoCtx(ctx),
		Timeout:         90 * time.Second,
	}, nil)
	if err != nil {
		return "", false, err
	}
	s := res.Session
	var ended, stuck bool
	if g.tty {
		ended, stuck, err = attachSession(ctx, h, s.ID, s.Name)
		g.readerStuck = g.readerStuck || stuck
	} else {
		d := client.CleanSession(*s) // the host's own text, only printed
		fmt.Fprintf(g.out, "Started %s/%s. Waiting for it to end (%s attach %s shows it)…\n", h.Name, d.Name, brand.Name, client.CommandTarget(h.Name, s.ID))
		ended, err = waitEnded(ctx, h, s.ID, 15*time.Minute)
	}
	return s.ID, ended, err
}

// waitEnded waits until a session ends (or disappears from the host's session
// list), or for limit. It reports whether the session ended.
func waitEnded(ctx context.Context, h client.Host, id string, limit time.Duration) (bool, error) {
	wctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err := client.Dial(wctx, h, true)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	for {
		list, err := conn.Sessions(wctx)
		if err != nil && ctx.Err() == nil && wctx.Err() == nil {
			return false, err
		}
		if err == nil {
			found := false
			for _, s := range list {
				if s.ID == id {
					found = true
					if !s.Alive || client.Ended(s) {
						return true, nil
					}
					break
				}
			}
			if !found {
				return true, nil
			}
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-wctx.Done():
			return false, nil
		case <-time.After(2 * time.Second):
		}
	}
}

// agentChecks asks the host about its agents again.
func (g *guide) agentChecks(ctx context.Context, h client.Host) ([]api.AgentCheck, error) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	conn, err := client.Dial(cctx, h, !g.readerStuck)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	checks, err := conn.AgentChecks(cctx)
	if err != nil {
		return nil, err
	}
	return checks, nil
}
