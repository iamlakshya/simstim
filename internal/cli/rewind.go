package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func rewindCmd() *cobra.Command {
	var list, yes, asJSON bool
	var secrets []string
	cmd := &cobra.Command{
		Use:   "rewind <host>/<session> [<n>]",
		Short: "Restore a microvm session to a stored disk checkpoint",
		Long: "Lists or restores disk checkpoints of a microvm session on a host whose filesystem\n" +
			"supports copy-on-write reflinks (such as XFS with reflinks or Btrfs). The supervisor\n" +
			"saves a checkpoint after each finished turn, keeping the last 10 by default\n" +
			"(sandbox.checkpoints in config.toml).\n\n" +
			"With --list, prints stored checkpoints newest first from 1. With a checkpoint number,\n" +
			"shows its time and changed branches, asks before replacing the session disk (unless\n" +
			"-y is passed), stops the sandbox, saves the current disk as a new checkpoint (so\n" +
			"rewind <host>/<session> 1 undoes the rewind), restores the chosen checkpoint and its\n" +
			"agent conversation ID, and starts the sandbox again.",
		Example: "  " + brand.Name + " rewind my-vps/auth-fix --list\n" +
			"  " + brand.Name + " rewind my-vps/auth-fix --list --json\n" +
			"  " + brand.Name + " rewind my-vps/auth-fix 2\n" +
			"  " + brand.Name + " rewind my-vps/auth-fix 1 -y   # undo the last rewind",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if list && len(args) > 1 {
				return &client.UserError{
					Msg:  "--list cannot be combined with a checkpoint number",
					Hint: brand.Name + " rewind " + typedAddress(args[0]) + " --list",
					Code: "flags_conflict",
					Kind: client.KindUsage,
				}
			}
			var index int
			if len(args) == 2 {
				n, err := strconv.Atoi(args[1])
				if err != nil || n < 1 {
					return &client.UserError{
						Msg:  fmt.Sprintf("checkpoint %q must be a positive whole number", args[1]),
						Hint: brand.Name + " rewind " + typedAddress(args[0]) + " --list",
						Code: "bad_value",
						Kind: client.KindUsage,
					}
				}
				index = n
			}
			if cmd.Flags().Changed("secret") {
				var err error
				if secrets, err = parseNameList("--secret", secrets, false, "Pass one or more secret names from [secrets] in config.toml."); err != nil {
					return err
				}
			}
			return runRewind(cmd, args[0], rewindOpts{
				list:    list,
				index:   index,
				yes:     yes,
				asJSON:  asJSON,
				secrets: secrets,
			})
		},
	}
	cmd.Flags().BoolVar(&list, "list", false, "list stored disk checkpoints newest first")
	addYes(cmd, &yes, "answer yes to the rewind confirmation")
	addSecret(cmd, &secrets, "pass again a secret that the session started with and that hosts.toml does not give its host (repeatable, or comma-separated)")
	addJSON(cmd, &asJSON)
	return cmd
}

type rewindOpts struct {
	list    bool
	index   int
	yes     bool
	asJSON  bool
	secrets []string
}

func runRewind(cmd *cobra.Command, target string, o rewindOpts) error {
	addr, err := resolveAddress(cmd, target, false)
	if err != nil {
		return err
	}
	return addr.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
		lctx, lcancel := context.WithTimeout(ctx, 15*time.Second)
		listRes, err := f.conn.Checkpoints(lctx, f.s.ID)
		lcancel()
		if err != nil {
			return decorateRewindOffError(err, f.host.Name)
		}
		if o.list {
			return printRewindList(cmd, f.host.Name, *f.s, listRes, o.asJSON)
		}
		return executeRewind(ctx, cmd, f, listRes, o)
	})
}

func executeRewind(ctx context.Context, cmd *cobra.Command, f found, listRes api.CheckpointsResult, o rewindOpts) error {
	sessName := shown(nameOf(*f.s))
	listHint := fmt.Sprintf("%s rewind %s --list", brand.Name, client.CommandTarget(f.host.Name, f.s.ID))
	if len(listRes.Checkpoints) == 0 {
		return &client.UserError{
			Msg:  sessName + " has no checkpoints yet",
			Hint: listHint,
			Code: "rewind_unknown",
			Kind: client.KindNotFound,
		}
	}

	p := sessionPrompts(cmd, f.host.Name, f.s.ID)
	idx := o.index
	if idx == 0 {
		picked, err := pickCheckpointIndex(ctx, p, f.host.Name, *f.s, listRes, listHint)
		if err != nil {
			return err
		}
		idx = picked
	}
	if idx < 1 || idx > len(listRes.Checkpoints) {
		return &client.UserError{
			Msg:  fmt.Sprintf("%s has no checkpoint %d: it keeps %d", sessName, idx, len(listRes.Checkpoints)),
			Hint: listHint,
			Code: "rewind_unknown",
			Kind: client.KindNotFound,
		}
	}
	chosen := listRes.Checkpoints[idx-1]

	if !o.yes {
		if err := confirmRewind(ctx, p, sessName, idx, chosen, listRes.CurrentRefs); err != nil {
			return err
		}
	}

	values, err := fetchForkSecrets(ctx, cmd, f, o.secrets)
	if err != nil {
		return err
	}
	defer clear(values)

	rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
	defer rcancel()
	rw, err := f.conn.Rewind(rctx, api.RewindArgs{
		ID:      f.s.ID,
		Index:   idx,
		Name:    chosen.Name,
		Secrets: values,
	})
	if err != nil {
		return decorateRewindOffError(err, f.host.Name)
	}
	client.StoreFromContext(ctx).RememberSession(f.host.Name, rw.Session)
	if o.asJSON {
		return printJSONCmd(cmd, schema.RewindResult{
			V:          schema.Version,
			Host:       f.host.Name,
			ID:         f.s.ID,
			Checkpoint: rw.Checkpoint,
			Session:    mapSessionItem(f.host.Name, rw.Session),
		})
	}
	say(cmd, "Rewound %s on %s to checkpoint %d (%s).\n", sessName, shown(f.host.Name), idx, showCheckpointTime(chosen.CreatedAt))
	say(cmd, "Undo with: %s rewind %s 1\n", brand.Name, client.CommandTarget(f.host.Name, f.s.ID))
	return nil
}

func pickCheckpointIndex(ctx context.Context, p *prompter, hostName string, s client.Session, listRes api.CheckpointsResult, listHint string) (int, error) {
	if !p.on {
		return 0, &client.UserError{
			Msg:  "rewind needs a checkpoint number, and input is off",
			Hint: listHint,
			Code: "needs_answer",
			Kind: client.KindNeedsAnswer,
		}
	}
	writeCheckpointList(p.out, hostName, s, listRes)
	ans, err := p.ask(ctx, fmt.Sprintf("Choose a checkpoint (1-%d), or press Enter to cancel: ", len(listRes.Checkpoints)))
	if err != nil {
		return 0, err
	}
	if ans == "" {
		return 0, cancelled()
	}
	n, convErr := strconv.Atoi(ans)
	if convErr != nil || n < 1 || n > len(listRes.Checkpoints) {
		return 0, &client.UserError{
			Msg:  fmt.Sprintf("%s has no checkpoint %s: it keeps %d", shown(nameOf(s)), ans, len(listRes.Checkpoints)),
			Hint: listHint,
			Code: "rewind_unknown",
			Kind: client.KindNotFound,
		}
	}
	return n, nil
}

func confirmRewind(ctx context.Context, p *prompter, sessName string, idx int, chosen api.CheckpointMeta, currentRefs map[string]string) error {
	ts := showCheckpointTime(chosen.CreatedAt)
	if p.on {
		fmt.Fprintf(p.out, "Checkpoint %d (%s, %s):\n", idx, ts, shown(chosen.Name))
		changes := diffCheckpointRefs(currentRefs, chosen.Refs)
		if len(changes) == 0 {
			fmt.Fprintln(p.out, "  No branch head changes recorded.")
		} else {
			for _, line := range changes {
				fmt.Fprintf(p.out, "  %s\n", line)
			}
		}
	}
	ok, err := p.confirm(ctx, qRewind, fmt.Sprintf("Rewind %s to checkpoint %d (%s)?", sessName, idx, ts), "a yes to rewind")
	if err != nil {
		return err
	}
	if !ok {
		return cancelled()
	}
	return nil
}

func printRewindList(cmd *cobra.Command, hostName string, s client.Session, res api.CheckpointsResult, asJSON bool) error {
	if asJSON {
		items := make([]schema.Checkpoint, len(res.Checkpoints))
		for i, cp := range res.Checkpoints {
			idx := cp.Index
			if idx <= 0 {
				idx = i + 1
			}
			items[i] = schema.Checkpoint{
				Index:     idx,
				Name:      cp.Name,
				CreatedAt: cp.CreatedAt,
				TurnNS:    cp.TurnNS,
				Refs:      cloneStringMap(cp.Refs),
			}
		}
		return printJSONCmd(cmd, schema.RewindList{
			V:           schema.Version,
			Host:        hostName,
			ID:          s.ID,
			Checkpoints: items,
			CurrentRefs: cloneStringMap(res.CurrentRefs),
		})
	}
	if len(res.Checkpoints) == 0 {
		say(cmd, "No checkpoints yet for %s on %s.\n", shown(nameOf(s)), shown(hostName))
		if res.Paused != "" {
			say(cmd, "Checkpoints paused: %s.\n", shown(res.Paused))
		}
		return nil
	}
	var b strings.Builder
	writeCheckpointList(&b, hostName, s, res)
	outPrintf(cmd, "%s", b.String())
	return nil
}

func writeCheckpointList(w io.Writer, hostName string, s client.Session, res api.CheckpointsResult) {
	if len(res.Checkpoints) == 0 {
		fmt.Fprintf(w, "No checkpoints yet for %s on %s.\n", shown(nameOf(s)), shown(hostName))
		if res.Paused != "" {
			fmt.Fprintf(w, "Checkpoints paused: %s.\n", shown(res.Paused))
		}
		return
	}
	fmt.Fprintf(w, "Checkpoints for %s on %s (newest first):\n", shown(nameOf(s)), shown(hostName))
	if res.Paused != "" {
		fmt.Fprintf(w, "  (checkpoints paused: %s)\n", shown(res.Paused))
	}
	for i, cp := range res.Checkpoints {
		idx := cp.Index
		if idx <= 0 {
			idx = i + 1
		}
		refsSummary := formatCheckpointRefs(cp.Refs)
		if refsSummary != "" {
			fmt.Fprintf(w, "  %2d  %-20s  %s  %s\n", idx, showCheckpointTime(cp.CreatedAt), shown(cp.Name), refsSummary)
		} else {
			fmt.Fprintf(w, "  %2d  %-20s  %s\n", idx, showCheckpointTime(cp.CreatedAt), shown(cp.Name))
		}
	}
}

func formatCheckpointRefs(refs map[string]string) string {
	if len(refs) == 0 {
		return ""
	}
	names := make([]string, 0, len(refs))
	for k := range refs {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, min(len(names), 3))
	for i, name := range names {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("+%d more", len(names)-3))
			break
		}
		parts = append(parts, fmt.Sprintf("%s@%s", shown(name), shown(shortOID(refs[name]))))
	}
	return strings.Join(parts, ", ")
}

func diffCheckpointRefs(current, target map[string]string) []string {
	seen := make(map[string]struct{}, len(current)+len(target))
	for k := range current {
		seen[k] = struct{}{}
	}
	for k := range target {
		seen[k] = struct{}{}
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []string
	for _, branch := range names {
		cur, hasCur := current[branch]
		tgt, hasTgt := target[branch]
		cleanBranch := shown(branch)
		switch {
		case hasCur && hasTgt && cur != tgt:
			out = append(out, fmt.Sprintf("branch %s: %s -> %s", cleanBranch, shown(shortOID(cur)), shown(shortOID(tgt))))
		case hasCur && !hasTgt:
			out = append(out, fmt.Sprintf("branch %s: %s -> (absent)", cleanBranch, shown(shortOID(cur))))
		case !hasCur && hasTgt:
			out = append(out, fmt.Sprintf("branch %s: (absent) -> %s", cleanBranch, shown(shortOID(tgt))))
		}
	}
	return out
}

func shortOID(oid string) string {
	if len(oid) > 7 {
		return oid[:7]
	}
	return oid
}

func showCheckpointTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(showZone).Format("2 Jan 2006 15:04:05")
}

func decorateRewindOffError(err error, hostName string) error {
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "rewind_off" {
		return err
	}
	cp := *ue
	cp.Msg = strings.ReplaceAll(cp.Msg, "on this host:", "on "+hostName+":")
	cp.Hint = strings.ReplaceAll(cp.Hint, "<host>", client.ShellQuote(hostName))
	return &cp
}
