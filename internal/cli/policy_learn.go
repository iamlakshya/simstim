package cli

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func policyLearnCmd() *cobra.Command {
	var repo, profile string
	var all, dryRun, yes, asJSON bool
	cmd := &cobra.Command{
		Use:   "learn <host>/<session>",
		Short: "Turn selected observed network destinations into policy rules",
		Long: "Reads a session's trusted audit log and proposes one allow rule for each host\n" +
			"that unknown=allow, the classifier judge, or a held-request approval let through,\n" +
			"with its flow count. Pick rules from the list (or pass -y for all, or --dry-run\n" +
			"to preview) to write them to --repo, --profile or --all and push them live.",
		Example: "  " + brand.Name + " policy learn my-vps/auth-fix --repo .\n" +
			"  " + brand.Name + " policy learn my-vps/auth-fix --profile web --dry-run\n" +
			"  " + brand.Name + " policy learn my-vps/auth-fix --all -y --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPolicyLearn(cmd, args[0], repo, profile, all, dryRun, yes, asJSON)
		},
	}
	cmd.Flags().StringVar(&repo, "repo", "", "write chosen rules to [repos.\"<name>\"] in config.toml (use . for this repository)")
	addProfile(cmd, &profile, "write chosen rules to [profiles.<name>] in config.toml")
	addAll(cmd, &all, "write chosen rules to [network] in config.toml for all sessions")
	addDryRun(cmd, &dryRun, "print proposed rules without writing or sending them")
	addYes(cmd, &yes, "write every proposed rule without asking")
	addJSON(cmd, &asJSON)
	return cmd
}

// learnedRule is one host/destination proposed by `policy learn`.
type learnedRule struct {
	Target  string
	Count   int
	Sources []string
}

func runPolicyLearn(cmd *cobra.Command, addr, repo, profile string, all, dryRun, yes, asJSON bool) error {
	if _, err := storeOf(cmd).LoadSettingsRawStrict(); err != nil {
		return err
	}
	chosen, explicit, err := resolveLearnLayer(cmd.Context(), repo, profile, all)
	if err != nil {
		return err
	}

	var (
		sessHost  string
		sessID    string
		sessAddr  string
		sessRepo  string
		proposals []learnedRule
	)
	err = withSession(cmd, addr, func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if !dryRun {
			if derr := drainPolicyOnContact(ctx, h, conn); derr != nil {
				return derr
			}
		}
		sessHost = h.Name
		sessID = s.ID
		sessAddr = h.Name + "/" + s.ID
		sessRepo = s.Repo
		res, lerr := conn.PolicyLog(ctx, api.PolicyLogArgs{
			ID:    s.ID,
			Door:  "net",
			Limit: 10000,
		})
		if lerr != nil {
			return lerr
		}
		proposals = extractLearnedRules(res.Entries)
		return nil
	})
	if err != nil {
		return err
	}
	if !explicit {
		if sessRepo != "" {
			chosen = resolvedLayer{kind: "repo", name: sessRepo}
		} else {
			chosen = resolvedLayer{kind: "all"}
		}
	}

	if len(proposals) == 0 {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyLearnResult{V: schema.Version, Session: sessAddr, Layer: chosen.label(), DryRun: dryRun, Proposals: []schema.LearnedRule{}})
		}
		say(cmd, "No learned hosts found in %s.\n", shown(addr))
		return nil
	}

	if !asJSON {
		for i, p := range proposals {
			if err := outPrintf(cmd, "  %d. %-36s (%d %s, %s)\n", i+1, shown(p.Target), p.Count, plural(p.Count, "flow", "flows"), strings.Join(p.Sources, ", ")); err != nil {
				return err
			}
		}
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyLearnResult{V: schema.Version, Session: sessAddr, Layer: chosen.label(), DryRun: true, Proposals: mapLearnedRules(proposals)})
		}
		say(cmd, "Dry run: would offer %d rules for %s.\n", len(proposals), shown(chosen.label()))
		return nil
	}

	picked, err := pickLearnedRulesWith(cmd.Context(), sessionPrompts(cmd, sessHost, sessID), proposals, yes)
	if err != nil {
		return err
	}
	if len(picked) == 0 {
		return cancelled()
	}

	written, pushRes, pushErr, err := commitAndPushLearnedPolicyRules(cmd.Context(), storeOf(cmd), chosen, picked)
	if err != nil {
		return err
	}
	return emitPolicyLearnResult(cmd, chosen, sessAddr, proposals, written, pushRes, pushErr, asJSON)
}

func commitAndPushLearnedPolicyRules(
	ctx context.Context,
	st *client.Store,
	chosen resolvedLayer,
	picked []learnedRule,
) ([]schema.PolicyRule, client.PolicyPushResult, error, error) {
	unlock, err := client.LockPolicy(ctx)
	if err != nil {
		return nil, client.PolicyPushResult{}, nil, err
	}
	defer unlock()

	rawSettings, err := st.LoadSettingsRawStrict()
	if err != nil {
		return nil, client.PolicyPushResult{}, nil, err
	}
	for _, item := range picked {
		if lerr := client.CheckConfigLayerLock(rawSettings, nil, api.LayerKind(chosen.kind), chosen.name, "allow", api.DefaultPolicyDoor, item.Target); lerr != nil {
			return nil, client.PolicyPushResult{}, nil, lerr
		}
	}
	written := make([]schema.PolicyRule, 0, len(picked))
	scope := client.PolicyScope{Kind: chosen.kind, Name: chosen.name}
	for _, item := range picked {
		id, _, werr := client.AddConfigPolicyDoorRule(ctx, chosen.kind, chosen.name, "allow", api.DefaultPolicyDoor, item.Target)
		if werr != nil {
			if len(written) > 0 {
				_, _ = pushPolicyAfterFileEdit(ctx, st, scope)
			}
			return nil, client.PolicyPushResult{}, nil, werr
		}
		written = append(written, schema.PolicyRule{
			ID:     id,
			Action: "allow",
			Door:   api.DefaultPolicyDoor,
			Target: item.Target,
			Layer:  chosen.label(),
		})
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(ctx, st, scope)
	return written, pushRes, pushErr, nil
}

func emitPolicyLearnResult(
	cmd *cobra.Command,
	chosen resolvedLayer,
	sessAddr string,
	proposals []learnedRule,
	written []schema.PolicyRule,
	pushRes client.PolicyPushResult,
	pushErr error,
	asJSON bool,
) error {
	return finishPolicyFilePush(cmd, asJSON, pushRes, pushErr, schema.PolicyLearnResult{
		V:         schema.Version,
		Session:   sessAddr,
		Layer:     chosen.label(),
		Proposals: mapLearnedRules(proposals),
		Written:   written,
		Updated:   mapPolicyPushUpdates(pushRes.Updated),
		Failed:    mapPolicyPushFailures(pushRes.Failed),
		Unreached: pushRes.Unreached,
	}, fmt.Sprintf("Wrote %d %s to %s (config.toml).", len(written), plural(len(written), "rule", "rules"), shown(chosen.label())))
}

func resolveLearnLayer(ctx context.Context, repo, profile string, all bool) (resolvedLayer, bool, error) {
	var picked []resolvedLayer
	if strings.TrimSpace(repo) != "" {
		r, err := resolvePolicyRepoFlag(ctx, repo)
		if err != nil {
			return resolvedLayer{}, false, err
		}
		picked = append(picked, resolvedLayer{kind: "repo", name: r})
	}
	if strings.TrimSpace(profile) != "" {
		picked = append(picked, resolvedLayer{kind: "profile", name: strings.TrimSpace(profile)})
	}
	if all {
		picked = append(picked, resolvedLayer{kind: "all"})
	}
	if len(picked) > 1 {
		return resolvedLayer{}, false, &client.UserError{
			Msg:  "pick one target layer: --repo, --profile or --all",
			Hint: "Pass only one layer flag.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if len(picked) == 0 {
		return resolvedLayer{}, false, nil
	}
	return picked[0], true, nil
}

func extractLearnedRules(entries []api.PolicyLogEntry) []learnedRule {
	type agg struct {
		count   int
		sources map[string]bool
	}
	byTarget := map[string]*agg{}
	for _, entry := range entries {
		if entry.Event != "egress" || entry.Detail == "" {
			continue
		}
		d := api.ParsePolicyLogDetail(entry)
		if d == nil || d.Kind != "net" || d.Host == "" {
			continue
		}
		src := learnedSource(d)
		if src == "" {
			continue
		}
		target := strings.ToLower(strings.TrimSpace(d.Host))
		if d.Port > 0 && d.Port != 443 {
			target = formatHeldHostPort(target, d.Port)
		}
		a := byTarget[target]
		if a == nil {
			a = &agg{sources: map[string]bool{}}
			byTarget[target] = a
		}
		a.count++
		a.sources[src] = true
	}
	out := make([]learnedRule, 0, len(byTarget))
	for target, a := range byTarget {
		srcs := make([]string, 0, len(a.sources))
		for s := range a.sources {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		out = append(out, learnedRule{Target: target, Count: a.count, Sources: srcs})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Target < out[j].Target
	})
	return out
}

func learnedSource(d *api.PolicyLogDetail) string {
	switch {
	case d.Decision == "allow-unknown" || d.Rule == "unknown:allow":
		return "allow-unknown"
	case d.Decision == "allow" && (strings.HasPrefix(d.Rule, "classify:") || strings.HasPrefix(d.Rule, "classifier:") || strings.HasPrefix(d.Rule, "judge:")):
		return "judge"
	case d.Decision == "allow" && (strings.HasPrefix(d.Rule, "grant:") || strings.HasPrefix(d.Rule, "once:") || strings.HasPrefix(d.Rule, "hold:")):
		return "hold"
	default:
		return ""
	}
}

func pickLearnedRulesWith(ctx context.Context, p *prompter, proposals []learnedRule, yes bool) ([]learnedRule, error) {
	if yes {
		return proposals, nil
	}
	if !p.on {
		return nil, p.needs(qPolicyLearn, "a rule selection")
	}
	ans, err := p.ask(ctx, "Pick rules to write (numbers like 1,3, or all; Enter cancels): ")
	if err != nil {
		return nil, err
	}
	if ans == "" {
		return nil, nil
	}
	if strings.EqualFold(ans, "all") || strings.EqualFold(ans, "a") {
		return proposals, nil
	}
	seen := map[int]bool{}
	var out []learnedRule
	for _, tok := range strings.FieldsFunc(ans, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		n, perr := strconv.Atoi(tok)
		if perr != nil || n < 1 || n > len(proposals) {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("invalid rule number %q", tok),
				Hint: fmt.Sprintf("Pick numbers from 1 to %d, or pass -y for all.", len(proposals)),
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, proposals[n-1])
		}
	}
	return out, nil
}
