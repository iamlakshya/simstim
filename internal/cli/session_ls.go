package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// listSessions asks a host for its sessions. Tests replace it.
var listSessions = func(ctx context.Context, conn *client.Conn) ([]client.Session, error) { return conn.Sessions(ctx) }

type hostSessions struct {
	Host     string           `json:"host"`
	Sessions []client.Session `json:"sessions"`
	Error    string           `json:"error,omitempty"`
	// err is the error behind Error, and at is when the host's list arrived.
	err error
	at  time.Time
}

// rememberListsOn writes the lists of the hosts that answered to the session
// cache under st, each with the time when it arrived, so that the picker, the
// launcher and bare session addresses read them at once.
func rememberListsOn(st *client.Store, results []hostSessions) {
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
	st.RememberLists(lists)
}

// listAll asks every host for its sessions concurrently, bounded to
// maxHostFanout simultaneous dials. Listing does not boot stopped VMs or
// resume paused sandboxes.
func listAll(ctx context.Context, hosts []client.Host) []hostSessions {
	results := make([]hostSessions, len(hosts))
	sem := make(chan struct{}, maxHostFanout)
	var wg sync.WaitGroup
	for i, h := range hosts {
		if err := ctx.Err(); err != nil {
			results[i] = hostSessions{Host: h.Name, Error: err.Error(), err: err}
			continue
		}
		select {
		case <-ctx.Done():
			results[i] = hostSessions{Host: h.Name, Error: ctx.Err().Error(), err: ctx.Err()}
			continue
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, h client.Host) {
			defer wg.Done()
			defer func() { <-sem }()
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
				if upd, lck, derr := client.DrainPendingPolicyForHost(ctx, h, conn, list); derr != nil {
					results[i].Error, results[i].err = derr.Error(), derr
				} else if upd > 0 || lck != nil {
					if refreshed, rerr := listSessions(ctx, conn); rerr == nil {
						list = refreshed
					}
				}
				results[i].at = time.Now()
			}
			results[i].Sessions = list
		}(i, h)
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
	ios := SystemIOStreams()
	_ = printSessionsWithDrift(ios.Out, ios.ColorOutEnabled(), all, nil, nil)
}

func sessionDriftedForDisplay(settings *client.Settings, hostMap map[string]client.Host, hostName string, s client.Session) bool {
	if settings == nil {
		return false
	}
	var hp *client.Host
	if h, ok := hostMap[hostName]; ok {
		hp = &h
	}
	drifted, err := client.SessionPolicyDrifted(*settings, hp, s)
	return err != nil || drifted
}

func printSessionsWithDrift(out io.Writer, colour bool, all []hostSessions, settings *client.Settings, hostMap map[string]client.Host) error {
	ew := &errWriter{w: out}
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
			if wl := lsWallLabel(s.Wall, sessionDriftedForDisplay(settings, hostMap, r.Host, s)); wl != "" {
				wallW = max(wallW, len([]rune(wl)))
			}
		}
	}
	for _, r := range results {
		host := shown(r.Host)
		if r.Error != "" {
			fmt.Fprintf(ew, "%s  ◌ %s\n", host, shown(r.Error))
			continue
		}
		if len(r.Sessions) == 0 {
			fmt.Fprintf(ew, "%s  no sessions\n", host)
			continue
		}
		ordered, indented := groupSessionsForLS(r.Sessions)
		for i, s := range ordered {
			name := shown(s.Name)
			if indented[i] {
				name = "  " + name
			}
			extra := lsSessionExtraColored(s, colour)
			if wallW > 0 {
				wl := lsWallLabel(s.Wall, sessionDriftedForDisplay(settings, hostMap, r.Host, s))
				if wl == "" {
					wl = "-"
				}
				fmt.Fprintf(ew, "%-14s %-10s %-20s %-9s %-*s %-*s %6s  %s%s\n", host, shown(s.ID), trunc(name, 20), shown(s.Agent), wallW, wl, stateW, stateLabel(s), age(s.CreatedAt), shown(s.Cwd), extra)
			} else {
				fmt.Fprintf(ew, "%-14s %-10s %-20s %-9s %-*s %6s  %s%s\n", host, shown(s.ID), trunc(name, 20), shown(s.Agent), stateW, stateLabel(s), age(s.CreatedAt), shown(s.Cwd), extra)
			}
		}
	}
	return ew.err
}

func groupSessionsForLS(list []client.Session) (ordered []client.Session, indented []bool) {
	byID := make(map[string]bool, len(list))
	children := map[string][]int{}
	for _, s := range list {
		byID[s.ID] = true
	}
	for i, s := range list {
		if s.SandboxOf != "" && s.SandboxOf != s.ID && byID[s.SandboxOf] {
			children[s.SandboxOf] = append(children[s.SandboxOf], i)
		}
	}
	if len(children) == 0 {
		return list, make([]bool, len(list))
	}
	ordered = make([]client.Session, 0, len(list))
	indented = make([]bool, 0, len(list))
	placed := make([]bool, len(list))
	for i, s := range list {
		if placed[i] || (s.SandboxOf != "" && s.SandboxOf != s.ID && byID[s.SandboxOf]) {
			continue
		}
		placed[i] = true
		ordered = append(ordered, s)
		indented = append(indented, false)
		for _, ci := range children[s.ID] {
			if placed[ci] {
				continue
			}
			placed[ci] = true
			ordered = append(ordered, list[ci])
			indented = append(indented, true)
		}
	}
	for i, s := range list {
		if !placed[i] {
			placed[i] = true
			ordered = append(ordered, s)
			indented = append(indented, false)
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
			st := storeOf(cmd)
			hosts, err := st.LoadHosts()
			if err != nil {
				return err
			}
			if len(args) == 1 || hostName != "" {
				h, err := lsHost(st, args, hostName)
				if err != nil {
					return err
				}
				hosts = []client.Host{h}
			}
			if len(hosts) == 0 {
				return &client.UserError{Msg: "no hosts yet", Hint: brand.Name + " host add <name>", Code: "no_hosts"}
			}
			results := listAll(cmd.Context(), hosts)
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			rememberListsOn(st, results)
			if asJSON {
				return printJSONCmd(cmd, mapHostSessionsList(results))
			}
			var settingsPtr *client.Settings
			if rawSettings, cerr := st.LoadSettingsRawStrict(); cerr == nil {
				settingsPtr = &rawSettings
			}
			hostMap := make(map[string]client.Host, len(hosts))
			for _, h := range hosts {
				hostMap[h.Name] = h
			}
			ios := ioOf(cmd)
			return printSessionsWithDrift(ios.Out, ios.ColorOutEnabled() && !boolFlag(cmd, "no-color"), results, settingsPtr, hostMap)
		},
	}
	addHostFlag(cmd, &hostName, "only this host, as the argument does")
	addJSON(cmd, &asJSON)
	return cmd
}

// lsHost is the one host that ls lists: its argument, or --host, which
// stays as a kept alias. Two different hosts are a usage error.
func lsHost(st *client.Store, args []string, flag string) (client.Host, error) {
	if len(args) == 1 && flag != "" && flag != args[0] {
		hint := brand.Name + " ls " + args[0]
		if !client.ValidHostName(args[0]) {
			hint = brand.Name + " host ls (lists the hosts)"
		}
		return client.Host{}, &client.UserError{Msg: fmt.Sprintf("ls got two hosts: %s and %s", args[0], flag),
			Hint: hint, Code: "two_hosts", Kind: client.KindUsage}
	}
	if len(args) == 1 {
		return st.FindHost(args[0])
	}
	h, err := st.FindHost(flag)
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
	return ageAt(time.Now(), t)
}
