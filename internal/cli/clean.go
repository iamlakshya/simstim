package cli

import (
	"fmt"
	"io"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// What a host sends is not trusted, and a command prints it cleaned
// (api.CleanText): a session's name, folder and reason, a process's name,
// a path, an error. Requests use the host's own values, and so does JSON
// output, where printJSON escapes what a terminal could act on. printError
// cleans every error that a command returns too, whatever built it, so an
// error that a site forgot to clean still prints clean.

// printPorts prints a session's ports. A process in the session names
// itself, so its name is the session's own text. Walled sessions mark each
// port as claimed by the guest, granted by the supervisor, or both (spec 7.4).
func printPorts(w io.Writer, ports []client.Port) error {
	ew := &errWriter{w: w}
	for _, p := range ports {
		addr := client.CleanLine(p.Address)
		if !p.Claimed && !p.Granted {
			fmt.Fprintf(ew, "%-6d %-16s %s (pid %d)\n", p.Port, addr, client.CleanLine(p.Process), p.PID)
			continue
		}
		tag := portStateTag(p)
		if p.PID > 0 {
			fmt.Fprintf(ew, "%-6d %-16s %s (pid %d) [%s]\n", p.Port, addr, client.CleanLine(p.Process), p.PID, tag)
		} else {
			fmt.Fprintf(ew, "%-6d %-16s - [%s]\n", p.Port, addr, tag)
		}
	}
	return ew.err
}

func portStateTag(p client.Port) string {
	switch {
	case p.Claimed && p.Granted:
		return "claimed, granted"
	case p.Granted:
		return "granted"
	default:
		return "claimed"
	}
}

// printRestore prints what a host restore did with each session, as
// RestoreResult.Text does, from a cleaned copy: every field is the host's
// text, the step to try too.
func printRestore(w io.Writer, res []api.RestoreResult) {
	for _, r := range res {
		r.ID, r.Name, r.Action = client.CleanLine(r.ID), client.CleanLine(r.Name), client.CleanLine(r.Action)
		r.Why, r.Hint = client.CleanLine(r.Why), client.CleanLine(r.Hint)
		fmt.Fprint(w, r.Text())
	}
}

// cleanAlertsInfo is a copy of a host's alerts file to print, cleaned. A
// token is never printed, only whether there is one.
func cleanAlertsInfo(info client.AlertsInfo) client.AlertsInfo {
	info.Path, info.Error, info.Hint = client.CleanPath(info.Path), client.CleanLine(info.Error), client.CleanLine(info.Hint)
	if info.Config == nil {
		return info
	}
	c := *info.Config
	c.Events = cleanList(c.Events)
	c.Delay, c.MinTurn = client.CleanLine(c.Delay), client.CleanLine(c.MinTurn)
	dests := make([]client.AlertDestination, len(c.Destinations))
	for i, d := range c.Destinations {
		d.Type, d.Events = client.CleanLine(d.Type), cleanList(d.Events)
		d.Run, d.URL, d.TokenFile = client.CleanLine(d.Run), client.CleanLine(d.URL), client.CleanPath(d.TokenFile)
		d.Priority, d.Click, d.Format = client.CleanLine(d.Priority), client.CleanLine(d.Click), client.CleanLine(d.Format)
		dests[i] = d
	}
	c.Destinations = dests
	info.Config = &c
	return info
}

// cleanList cleans each item of a list from a host, in a new list.
func cleanList(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = client.CleanLine(s)
	}
	return out
}

// jsonSafe escapes terminal-unsafe Unicode characters in encoded JSON via the
// shared implementation in internal/api.
func jsonSafe(b []byte) []byte { return api.JSONSafe(b) }
