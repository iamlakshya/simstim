package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type pruneHostJSON struct {
	Host          string             `json:"host"`
	DryRun        bool               `json:"dry_run,omitempty"`
	Sessions      []api.PruneSession `json:"sessions"`
	RemovedImages []string           `json:"removed_images,omitempty"`
	Error         string             `json:"error,omitempty"`
}

func pruneCmd() *cobra.Command {
	var stoppedBefore string
	var dryRun, yes, asJSON bool
	cmd := &cobra.Command{
		Use:   "prune [<host>]",
		Short: "Remove stopped sessions with no unpulled commits",
		Long: "Lists stopped sessions that have no commits waiting to be pulled, and removes them after a\n" +
			"question. Sessions with unpulled commits are kept and listed with their count. With --dry-run,\n" +
			"nothing is removed.",
		Example: "  " + brand.Name + " prune\n" +
			"  " + brand.Name + " prune my-vps --stopped-before 7d --dry-run\n" +
			"  " + brand.Name + " prune my-vps -y --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPrune(cmd, args, stoppedBefore, dryRun, yes, asJSON)
		},
	}
	cmd.Flags().StringVar(&stoppedBefore, "stopped-before", "", "only sessions stopped before this age or time (such as 7d, 24h or 2026-01-01T00:00:00Z)")
	addDryRun(cmd, &dryRun, "list what prune would remove without removing anything")
	addYes(cmd, &yes, "remove stopped sessions without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

func parseStoppedBefore(raw string, now time.Time) (*time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if d, err := api.ParseRunDuration(s); err == nil && d > 0 {
		u := now.UTC().Add(-d)
		return &u, nil
	}
	return nil, &client.UserError{
		Msg:  fmt.Sprintf("--stopped-before: %q is not a duration or RFC 3339 time", raw),
		Hint: "Pass a duration such as 7d or 24h, or a time such as 2026-01-01T00:00:00Z.",
		Code: "bad_value",
		Kind: client.KindUsage,
	}
}

func runPrune(cmd *cobra.Command, args []string, stoppedBefore string, dryRun, yes, asJSON bool) error {
	cutoff, err := parseStoppedBefore(stoppedBefore, time.Now())
	if err != nil {
		return err
	}
	st := storeOf(cmd)
	hosts, singleHost, err := resolvePruneHosts(st, args)
	if err != nil {
		return err
	}
	ctx := client.WithStore(cmd.Context(), st)
	preview, err := queryPruneHosts(ctx, hosts, singleHost, api.PruneArgs{
		StoppedBefore: cutoff,
		DryRun:        true,
	})
	if err != nil {
		return err
	}
	removable := countRemovableSessions(preview)
	if dryRun {
		return outputPruneResult(cmd, preview, true, asJSON)
	}
	if removable == 0 {
		return outputNothingToPrune(cmd, preview, asJSON)
	}
	if !yes {
		if err := confirmPrune(cmd, preview, removable, asJSON); err != nil {
			return err
		}
	}
	results, err := queryPruneHosts(ctx, hosts, singleHost, api.PruneArgs{
		StoppedBefore: cutoff,
		DryRun:        false,
	})
	if err != nil {
		return err
	}
	cleanupErr := forgetRemovedSessions(ctx, cmd, st, hosts, results)
	if err := outputPruneResult(cmd, results, false, asJSON); err != nil {
		if cleanupErr != nil {
			if asJSON {
				note(cmd, "cleanup_failed", cleanupErr.Error())
			} else {
				say(cmd, "Warning: %s\n", shown(cleanupErr.Error()))
			}
		}
		return err
	}
	return cleanupErr
}

func countRemovableSessions(preview []pruneHostJSON) int {
	n := 0
	for _, r := range preview {
		for _, s := range r.Sessions {
			if s.Action == "would_remove" {
				n++
			}
		}
	}
	return n
}

func outputPruneResult(cmd *cobra.Command, results []pruneHostJSON, dryRun, asJSON bool) error {
	if asJSON {
		if err := printJSONCmd(cmd, mapPruneHosts(results)); err != nil {
			return err
		}
		if pruneFailureError(results) != nil {
			return silentError{code: 1}
		}
		return nil
	}
	if err := printPruneTable(ioOf(cmd).Out, results, dryRun); err != nil {
		return err
	}
	return pruneFailureError(results)
}

func outputNothingToPrune(cmd *cobra.Command, preview []pruneHostJSON, asJSON bool) error {
	if asJSON {
		for i := range preview {
			preview[i].DryRun = false
		}
		if err := printJSONCmd(cmd, mapPruneHosts(preview)); err != nil {
			return err
		}
		if pruneFailureError(preview) != nil {
			return silentError{code: 1}
		}
		return nil
	}
	if err := printPruneTable(ioOf(cmd).Out, preview, false); err != nil {
		return err
	}
	if err := pruneFailureError(preview); err != nil {
		return err
	}
	say(cmd, "No stopped sessions to remove.\n")
	return nil
}

func pruneFailureError(results []pruneHostJSON) error {
	failedHosts, failedSessions := 0, 0
	for _, r := range results {
		if r.Error != "" {
			failedHosts++
			continue
		}
		for _, s := range r.Sessions {
			if s.Action == "error" {
				failedSessions++
			}
		}
	}
	switch {
	case failedHosts > 0 && failedSessions > 0:
		return &client.UserError{
			Msg:  fmt.Sprintf("prune failed on %d %s and %d %s", failedHosts, plural(failedHosts, "host", "hosts"), failedSessions, plural(failedSessions, "session", "sessions")),
			Hint: fmt.Sprintf("Check unreachable hosts with %s host doctor <host>, then run %s prune again.", brand.Name, brand.Name),
			Code: "prune_failed",
			Kind: client.KindFailed,
		}
	case failedHosts > 0:
		return &client.UserError{
			Msg:  fmt.Sprintf("could not prune %d %s", failedHosts, plural(failedHosts, "host", "hosts")),
			Hint: fmt.Sprintf("Check unreachable hosts with %s host doctor <host>, then run %s prune again.", brand.Name, brand.Name),
			Code: "prune_failed",
			Kind: client.KindFailed,
		}
	case failedSessions > 0:
		return &client.UserError{
			Msg:  fmt.Sprintf("could not remove %d %s", failedSessions, plural(failedSessions, "session", "sessions")),
			Hint: fmt.Sprintf("Inspect the failed sessions and run %s prune again.", brand.Name),
			Code: "prune_failed",
			Kind: client.KindFailed,
		}
	default:
		return nil
	}
}

func confirmPrune(cmd *cobra.Command, preview []pruneHostJSON, removable int, asJSON bool) error {
	if !asJSON {
		_ = printPruneTable(ioOf(cmd).ErrOut, preview, true)
	}
	noun := "sessions"
	if removable == 1 {
		noun = "session"
	}
	ok, err := prompts(cmd).confirm(
		cmd.Context(),
		qPrune,
		fmt.Sprintf("Remove %d stopped %s?", removable, noun),
		fmt.Sprintf("a yes to remove %d stopped %s", removable, noun),
	)
	if err != nil {
		return err
	}
	if !ok {
		return cancelled()
	}
	return nil
}

func forgetRemovedSessions(ctx context.Context, cmd *cobra.Command, st *client.Store, hosts []client.Host, results []pruneHostJSON) error {
	byHost := make(map[string][]string, len(results))
	hostByName := make(map[string]client.Host, len(hosts))
	for _, h := range hosts {
		hostByName[h.Name] = h
	}
	var destroyHosts []client.Host
	destroyedSet := map[string]bool{}
	for _, r := range results {
		h, hasHost := hostByName[r.Host]
		allowDestroy := hasHost && pruneRowAllowsMachineDestroy(r)
		for _, s := range r.Sessions {
			if s.Action != "removed" {
				continue
			}
			byHost[r.Host] = append(byHost[r.Host], s.ID)
			if allowDestroy && !destroyedSet[h.Name] && engine.SessionMachineOwnsSession(st, h, &client.Session{ID: s.ID, Name: s.Name}) {
				destroyedSet[h.Name] = true
				destroyHosts = append(destroyHosts, h)
			}
		}
	}
	st.ForgetSessionsByHost(byHost)
	var errs []error
	if err := st.ForgetFolderSessionsByHost(byHost); err != nil {
		errs = append(errs, &client.UserError{
			Msg:  "pruned sessions, but could not clean folder-sessions.json: " + err.Error(),
			Hint: fmt.Sprintf("Check permissions on %s.", st.AbbrevPath(st.StateDir())),
			Code: "cleanup_failed",
			Kind: client.KindFailed,
		})
	}
	for _, h := range destroyHosts {
		if err := destroyEmptySessionMachine(ctx, cmd, h); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func pruneRowAllowsMachineDestroy(r pruneHostJSON) bool {
	if r.Error != "" {
		return false
	}
	for _, s := range r.Sessions {
		if s.Action == "kept" || s.Action == "error" {
			return false
		}
	}
	return true
}

func resolvePruneHosts(st *client.Store, args []string) ([]client.Host, bool, error) {
	if len(args) == 1 {
		h, err := st.FindHost(args[0])
		if err != nil {
			return nil, true, err
		}
		return []client.Host{h}, true, nil
	}
	hosts, err := st.LoadHosts()
	if err != nil {
		return nil, false, err
	}
	if len(hosts) == 0 {
		return nil, false, &client.UserError{Msg: "no hosts yet", Hint: brand.Name + " host add <name>", Code: "no_hosts"}
	}
	return hosts, false, nil
}

func queryPruneHosts(ctx context.Context, hosts []client.Host, singleHost bool, req api.PruneArgs) ([]pruneHostJSON, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type hostOutcome struct {
		row      pruneHostJSON
		err      error
		answered bool
	}
	outs := make([]hostOutcome, len(hosts))
	sem := make(chan struct{}, maxHostFanout)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host client.Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				outs[idx] = hostOutcome{err: ctx.Err()}
				return
			}
			outs[idx] = queryOnePruneHost(ctx, host, singleHost, req)
		}(i, h)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make([]pruneHostJSON, 0, len(hosts))
	var firstErr error
	answered := 0
	for _, o := range outs {
		if o.err != nil {
			if singleHost {
				return nil, o.err
			}
			if firstErr == nil {
				firstErr = o.err
			}
			results = append(results, o.row)
			continue
		}
		if o.answered {
			answered++
		}
		results = append(results, o.row)
	}
	if answered == 0 && firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func queryOnePruneHost(ctx context.Context, h client.Host, singleHost bool, req api.PruneArgs) struct {
	row      pruneHostJSON
	err      error
	answered bool
} {
	hctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	dialCtx := hctx
	if !singleHost {
		dialCtx = client.WithoutWake(hctx)
	}
	conn, err := client.Dial(dialCtx, h, false)
	if err != nil {
		return struct {
			row      pruneHostJSON
			err      error
			answered bool
		}{
			row: pruneHostJSON{Host: h.Name, DryRun: req.DryRun, Sessions: []api.PruneSession{}, Error: err.Error()},
			err: err,
		}
	}
	res, err := conn.Prune(hctx, req)
	conn.Close()
	if err != nil {
		return struct {
			row      pruneHostJSON
			err      error
			answered bool
		}{
			row: pruneHostJSON{Host: h.Name, DryRun: req.DryRun, Sessions: []api.PruneSession{}, Error: err.Error()},
			err: err,
		}
	}
	sessions := res.Sessions
	if sessions == nil {
		sessions = []api.PruneSession{}
	}
	return struct {
		row      pruneHostJSON
		err      error
		answered bool
	}{
		row: pruneHostJSON{
			Host:          h.Name,
			DryRun:        req.DryRun,
			Sessions:      sessions,
			RemovedImages: res.RemovedImages,
		},
		answered: true,
	}
}

func printPruneTable(w io.Writer, results []pruneHostJSON, dryRun bool) error {
	ew := &errWriter{w: w}
	anyRows := false
	for _, r := range results {
		host := shown(r.Host)
		if r.Error != "" {
			fmt.Fprintf(ew, "%s  ◌ %s\n", host, shown(r.Error))
			anyRows = true
			continue
		}
		for _, s := range r.Sessions {
			anyRows = true
			name := s.Name
			if name == "" {
				name = s.ID
			}
			status := pruneStatusText(s)
			stopped := "-"
			if !s.StoppedAt.IsZero() {
				stopped = age(s.StoppedAt)
			}
			fmt.Fprintf(ew, "%-14s %-10s %-20s %6s  %s\n", host, shown(s.ID), trunc(shown(name), 20), stopped, status)
		}
		for _, img := range r.RemovedImages {
			anyRows = true
			fmt.Fprintf(ew, "%-14s image      %s  removed\n", host, shown(img))
		}
	}
	if !anyRows && dryRun {
		fmt.Fprintln(ew, "No stopped sessions to remove.")
	}
	return ew.err
}

func pruneStatusText(s api.PruneSession) string {
	switch s.Action {
	case "would_remove":
		return "would remove"
	case "removed":
		return "removed"
	case "kept":
		if s.Reason != "" {
			return "kept (" + shown(s.Reason) + ")"
		}
		return "kept"
	case "error":
		return "error (" + shown(s.Error) + ")"
	default:
		return shown(s.Action)
	}
}
