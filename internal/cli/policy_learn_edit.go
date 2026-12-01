package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	rawSettings, err := client.LoadSettingsRawStrict()
	if err != nil {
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
		drainPolicyOnContact(ctx, h, conn)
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
		out := ioOf(cmd).Out
		for i, p := range proposals {
			fmt.Fprintf(out, "  %d. %-36s (%d %s, %s)\n", i+1, shown(p.Target), p.Count, pluralWord(p.Count, "flow", "flows"), strings.Join(p.Sources, ", "))
		}
	}
	if dryRun {
		if asJSON {
			return printJSONCmd(cmd, schema.PolicyLearnResult{V: schema.Version, Session: sessAddr, Layer: chosen.label(), DryRun: true, Proposals: mapLearnedRules(proposals)})
		}
		say(cmd, "Dry run: would offer %d rules for %s.\n", len(proposals), shown(chosen.label()))
		return nil
	}

	picked, err := pickLearnedRulesWith(sessionPrompts(cmd, sessHost, sessID), proposals, yes)
	if err != nil {
		return err
	}
	if len(picked) == 0 {
		return cancelled()
	}

	unlock, err := client.LockPolicy(cmd.Context())
	if err != nil {
		return err
	}
	defer unlock()

	for _, item := range picked {
		if lerr := client.CheckConfigLayerLock(rawSettings, nil, api.LayerKind(chosen.kind), chosen.name, "allow", api.DefaultPolicyDoor, item.Target); lerr != nil {
			return lerr
		}
	}
	var written []schema.PolicyRule
	for _, item := range picked {
		id, _, werr := client.AddConfigPolicyDoorRule(cmd.Context(), chosen.kind, chosen.name, "allow", api.DefaultPolicyDoor, item.Target)
		if werr != nil {
			return werr
		}
		written = append(written, schema.PolicyRule{
			ID:     id,
			Action: "allow",
			Door:   api.DefaultPolicyDoor,
			Target: item.Target,
			Layer:  chosen.label(),
		})
	}
	pushRes, pushErr := pushPolicyAfterFileEdit(cmd.Context(), storeOf(cmd), client.PolicyScope{Kind: chosen.kind, Name: chosen.name})
	if asJSON {
		if pushErr != nil {
			return policyPushError(pushErr, pushRes.Failed)
		}
		if err := printJSONCmd(cmd, schema.PolicyLearnResult{
			V:         schema.Version,
			Session:   sessAddr,
			Layer:     chosen.label(),
			Proposals: mapLearnedRules(proposals),
			Written:   written,
			Updated:   mapPolicyPushUpdates(pushRes.Updated),
			Failed:    mapPolicyPushFailures(pushRes.Failed),
			Unreached: pushRes.Unreached,
		}); err != nil {
			return err
		}
		if len(pushRes.Failed) > 0 {
			return silentError{code: 1}
		}
		return nil
	}
	say(cmd, "Wrote %d %s to %s (config.toml).\n", len(written), pluralWord(len(written), "rule", "rules"), shown(chosen.label()))
	reportPolicyPushResult(cmd, pushRes)
	return policyPushError(pushErr, pushRes.Failed)
}

func resolveLearnLayer(ctx context.Context, repo, profile string, all bool) (resolvedLayer, bool, error) {
	var picked []resolvedLayer
	if strings.TrimSpace(repo) != "" {
		r := strings.TrimSpace(repo)
		if r == "." {
			origin, err := client.RepoOrigin(ctx, ".")
			if err != nil {
				return resolvedLayer{}, false, err
			}
			r = origin
		} else {
			r = api.NormalizeRepoOrigin(r)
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
			target = fmt.Sprintf("%s:%d", target, d.Port)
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

func pickLearnedRulesWith(p *prompter, proposals []learnedRule, yes bool) ([]learnedRule, error) {
	if yes {
		return proposals, nil
	}
	if !p.on {
		return nil, p.needs(qPolicyLearn, "a rule selection")
	}
	ans, err := p.ask("Pick rules to write (numbers like 1,3, or all; Enter cancels): ")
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

func policyEditCmd() *cobra.Command {
	var hostName, repo, profile string
	var all bool
	cmd := &cobra.Command{
		Use:   "edit",
		Short: "Edit one policy file, check it and preview its live changes",
		Long: "Opens config.toml (or hosts.toml with --host) at the chosen layer's table in\n" +
			"$VISUAL or $EDITOR, then runs `config check` and `policy apply --dry-run`.",
		Example: "  " + brand.Name + " policy edit --all\n" +
			"  " + brand.Name + " policy edit --repo .\n" +
			"  " + brand.Name + " policy edit --profile untrusted\n" +
			"  " + brand.Name + " policy edit --host my-vps",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyEdit(cmd, hostName, repo, profile, all)
		},
	}
	addHostFlag(cmd, &hostName, "open hosts.toml at this host's table")
	cmd.Flags().StringVar(&repo, "repo", "", "open config.toml at [repos.\"<name>\"] (use . for this repository)")
	addProfile(cmd, &profile, "open config.toml at [profiles.<name>]")
	addAll(cmd, &all, "open config.toml at the top-level [network] table")
	return cmd
}

func runPolicyEdit(cmd *cobra.Command, hostName, repo, profile string, all bool) error {
	path, needle, err := resolveEditTarget(cmd.Context(), hostName, repo, profile, all)
	if err != nil {
		return err
	}
	editor := strings.TrimSpace(os.Getenv("VISUAL"))
	if editor == "" {
		editor = strings.TrimSpace(os.Getenv("EDITOR"))
	}
	if editor == "" {
		return &client.UserError{
			Msg:  "no editor is set in $VISUAL or $EDITOR",
			Hint: "Set $EDITOR (for example `export EDITOR=vi`), or edit " + path + " directly.",
			Code: "no_editor",
			Kind: client.KindFailed,
		}
	}
	parts := splitEditorCommand(editor)
	if len(parts) == 0 {
		return &client.UserError{
			Msg:  "editor command is empty",
			Hint: "Set $EDITOR or $VISUAL to an editor command.",
			Code: "no_editor",
			Kind: client.KindFailed,
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if _, serr := os.Stat(path); os.IsNotExist(serr) {
		if werr := os.WriteFile(path, nil, 0o600); werr != nil {
			return fmt.Errorf("create %s: %w", path, werr)
		}
	}
	line := findTOMLSectionLine(path, needle)
	args := append([]string(nil), parts[1:]...)
	if line > 1 && editorSupportsPlusLine(parts[0]) {
		args = append(args, fmt.Sprintf("+%d", line))
	}
	args = append(args, path)

	ios := ioOf(cmd)
	c := exec.CommandContext(cmd.Context(), parts[0], args...)
	c.Stdin, c.Stdout, c.Stderr = ios.In, ios.Out, ios.ErrOut
	if err := c.Run(); err != nil {
		return &client.UserError{
			Msg:  "the editor failed: " + err.Error(),
			Hint: "Set $EDITOR, or edit " + path + " directly.",
			Code: "editor_failed",
			Kind: client.KindFailed,
		}
	}

	rep := runConfigCheck(cmd)
	printConfigCheck(cmd, rep)
	if !rep.OK {
		return silentError{code: 1}
	}
	return runPolicyApply(cmd, true, false, false)
}

func resolveEditTarget(ctx context.Context, hostName, repo, profile string, all bool) (path, needle string, err error) {
	chosen := 0
	if strings.TrimSpace(hostName) != "" {
		chosen++
		path = filepath.Join(client.ConfigDir(), "hosts.toml")
		needle = fmt.Sprintf(`name = %q`, strings.TrimSpace(hostName))
	}
	if strings.TrimSpace(repo) != "" {
		chosen++
		r := strings.TrimSpace(repo)
		if r == "." {
			origin, rerr := client.RepoOrigin(ctx, ".")
			if rerr != nil {
				return "", "", rerr
			}
			r = origin
		} else {
			r = api.NormalizeRepoOrigin(r)
		}
		path = client.SettingsPath()
		needle = fmt.Sprintf(`[repos.%q`, r)
	}
	if strings.TrimSpace(profile) != "" {
		chosen++
		path = client.SettingsPath()
		needle = "[profiles." + strings.TrimSpace(profile)
	}
	if all {
		chosen++
		path = client.SettingsPath()
		needle = "[network]"
	}
	if chosen > 1 {
		return "", "", &client.UserError{
			Msg:  "pick one policy layer to edit: --host, --repo, --profile or --all",
			Hint: "Pass only one layer flag.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if chosen == 0 {
		return client.SettingsPath(), "[network]", nil
	}
	return path, needle, nil
}

func findTOMLSectionLine(path, needle string) int {
	if needle == "" {
		return 1
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 1
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 1
}

func editorSupportsPlusLine(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	return slices.Contains([]string{"vi", "vim", "nvim", "nano", "emacs", "emacsclient", "micro", "joe", "mcedit", "less"}, base)
}

func splitEditorCommand(raw string) []string {
	var parts []string
	var cur strings.Builder
	var quote rune
	inTok := false
	for _, r := range raw {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inTok = true
		case r == ' ' || r == '\t':
			if inTok {
				parts = append(parts, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if inTok {
		parts = append(parts, cur.String())
	}
	return parts
}
