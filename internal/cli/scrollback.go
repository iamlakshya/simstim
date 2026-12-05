package cli

import (
	"fmt"
	"io"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// scrollbackAdvice is what host doctor says about sessions that draw full
// screen: their scrollback lives inside the agent, not in your terminal.
// When the agent has an inline mode, it says how to start it that way.
func scrollbackAdvice(sessions []client.Session) []string {
	var out []string
	for _, s := range sessions {
		if !s.Alive || !s.FullScreen {
			continue
		}
		a, ok := agents.Find(s.Agent)
		title := shown(s.Agent)
		if ok {
			title = a.Title
		}
		name := shown(nameOf(s))
		if ok && a.Inline.Has() {
			out = append(out, fmt.Sprintf("%s (%s) draws full screen, so your terminal keeps no scrollback of it. Try: Start it with `%s new … --inline`, or set agents.inline = true in config.toml.", name, title, brand.Name))
		} else {
			out = append(out, fmt.Sprintf("%s (%s) draws full screen and keeps its own scrollback; it has no inline mode", name, title))
		}
	}
	return out
}

// printScrollback prints scrollback advice for the already-fetched host
// sessions, returning any write error on w.
func printScrollback(w io.Writer, sessions []client.Session) error {
	ew := &errWriter{w: w}
	for _, line := range scrollbackAdvice(client.CleanSessions(sessions)) {
		fmt.Fprintf(ew, "  ! scrollback: %s\n", line)
	}
	return ew.err
}
