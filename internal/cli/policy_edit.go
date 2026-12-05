package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

var policyEditWaitDelay = 2 * time.Second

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
	st := storeOf(cmd)
	path, needles, err := resolveEditTarget(cmd.Context(), st, hostName, repo, profile, all)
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
	parts, err := client.SplitShellWords(editor)
	if err != nil {
		return &client.UserError{
			Msg:  "cannot parse editor command: " + err.Error(),
			Hint: "Fix quoting in $VISUAL or $EDITOR, or edit " + path + " directly.",
			Code: "bad_editor",
			Kind: client.KindUsage,
		}
	}
	if len(parts) == 0 {
		return &client.UserError{
			Msg:  "editor command is empty",
			Hint: "Set $EDITOR or $VISUAL to an editor command.",
			Code: "no_editor",
			Kind: client.KindFailed,
		}
	}
	if err := st.EnsureEditableFile(cmd.Context(), path); err != nil {
		return err
	}
	line, err := findTOMLSectionLine(path, needles...)
	if err != nil {
		return err
	}
	args := append([]string(nil), parts[1:]...)
	if line > 1 && editorSupportsPlusLine(parts[0]) {
		args = append(args, fmt.Sprintf("+%d", line))
	}
	args = append(args, path)

	ios := ioOf(cmd)
	//nolint:gosec // user-configured $VISUAL/$EDITOR command parsed via client.SplitShellWords
	c := exec.CommandContext(cmd.Context(), parts[0], args...)
	c.Stdin, c.Stdout, c.Stderr = ios.In, ios.Out, ios.ErrOut
	c.WaitDelay = policyEditWaitDelay
	if shouldIsolateEditorProcessGroup(ios) {
		configureEditorProcessGroup(c)
	}
	if err := c.Run(); err != nil {
		if cerr := cmd.Context().Err(); cerr != nil {
			return cerr
		}
		return &client.UserError{
			Msg:  "the editor failed: " + err.Error(),
			Hint: "Set $EDITOR, or edit " + path + " directly.",
			Code: "editor_failed",
			Kind: client.KindFailed,
		}
	}

	rep := runConfigCheck(cmd)
	if err := printConfigCheck(cmd, rep); err != nil {
		return err
	}
	if !rep.OK {
		return silentError{code: 1}
	}
	return runPolicyApply(cmd, true, false, false)
}

// shouldIsolateEditorProcessGroup reports whether none of stdio is attached to
// a TTY, so spawning the editor in its own process group cannot trigger
// SIGTTIN/SIGTTOU on a partially redirected controlling terminal.
func shouldIsolateEditorProcessGroup(ios *IOStreams) bool {
	return !ios.IsInTTY() && !ios.IsOutTTY() && !ios.IsErrTTY()
}

func resolveEditTarget(ctx context.Context, st *client.Store, hostName, repo, profile string, all bool) (path string, needles []string, err error) {
	chosen := 0
	if h := strings.TrimSpace(hostName); h != "" {
		chosen++
		path = st.HostsPath()
		needles = tomlHostNameNeedles(h)
	}
	if strings.TrimSpace(repo) != "" {
		chosen++
		r, rerr := resolvePolicyRepoFlag(ctx, repo)
		if rerr != nil {
			return "", nil, rerr
		}
		path = st.SettingsPath()
		needles = tomlSectionNeedles("repos", r)
	}
	if p := strings.TrimSpace(profile); p != "" {
		chosen++
		path = st.SettingsPath()
		needles = tomlSectionNeedles("profiles", p)
	}
	if all {
		chosen++
		path = st.SettingsPath()
		needles = []string{"[network]"}
	}
	if chosen > 1 {
		return "", nil, &client.UserError{
			Msg:  "pick one policy layer to edit: --host, --repo, --profile or --all",
			Hint: "Pass only one layer flag.",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if chosen == 0 {
		return st.SettingsPath(), []string{"[network]"}, nil
	}
	return path, needles, nil
}

// tomlHostNameNeedles returns both double-quoted and literal single-quoted
// TOML assignments for name = <host>, matching go-toml/v2's literal encoding.
func tomlHostNameNeedles(name string) []string {
	out := []string{fmt.Sprintf("name = %q", name)}
	if !strings.ContainsRune(name, '\'') {
		out = append(out, "name = '"+name+"'")
	}
	return out
}

// tomlSectionNeedles returns the TOML header patterns that identify
// [<table>.<name>] whether bare, double-quoted or literal-quoted.
func tomlSectionNeedles(table, name string) []string {
	out := []string{fmt.Sprintf("[%s.%q]", table, name)}
	if isTOMLBareKey(name) {
		out = append([]string{"[" + table + "." + name + "]"}, out...)
	}
	if !strings.ContainsRune(name, '\'') {
		out = append(out, "["+table+".'"+name+"']")
	}
	return out
}

func isTOMLBareKey(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func findTOMLSectionLine(path string, needles ...string) (int, error) {
	if len(needles) == 0 {
		return 1, nil
	}
	raw, exists, err := client.ReadConfigFileUser(path)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 1, nil
	}
	for i, line := range strings.Split(string(raw), "\n") {
		for _, needle := range needles {
			if needle != "" && matchTOMLSectionLine(line, needle) {
				return i + 1, nil
			}
		}
	}
	return 1, nil
}

// matchTOMLSectionLine matches a TOML table header or hosts.toml name line
// exactly without letting a prefix like [profiles.dev] match
// [profiles.dev-staging].
func matchTOMLSectionLine(line, needle string) bool {
	trimmed := strings.TrimSpace(stripTOMLComment(line))
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(needle, "[") && strings.HasSuffix(needle, "]") {
		if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
			return false
		}
		prefix := strings.TrimSuffix(needle, "]")
		if trimmed == needle {
			return true
		}
		return strings.HasPrefix(trimmed, prefix+".")
	}
	return trimmed == needle
}

func stripTOMLComment(line string) string {
	var quote rune
	esc := false
	for i, r := range line {
		switch {
		case esc:
			esc = false
		case r == '\\' && quote == '"':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '#':
			return line[:i]
		}
	}
	return line
}

func editorSupportsPlusLine(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	return slices.Contains([]string{"vi", "vim", "nvim", "nano", "emacs", "emacsclient", "micro", "joe", "mcedit", "less"}, base)
}
