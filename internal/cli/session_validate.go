package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func warnOldNewFlags(cmd *cobra.Command, o newOpts) {
	if o.usedOldDir {
		warnOld(cmd, oldNewShortDir)
	}
	if o.usedOldSetup {
		warnOld(cmd, oldNewSetup)
	}
	if o.usedOldNoSetup {
		warnOld(cmd, oldNewNoSetup)
	}
}

func validateNewOpts(cmd *cobra.Command, o *newOpts) (wl string, err error) {
	if err = client.CheckSessionName(o.name); err != nil {
		return "", err
	}
	if o.in != "" {
		if err = checkInFlags(cmd); err != nil {
			return "", err
		}
	}
	wl, err = parseWallFlag(o.wallLevel)
	if err != nil {
		return "", err
	}
	if cmd.Flags().Changed("secret") {
		if o.secrets, err = parseNameList("--secret", o.secrets, false, "Pass one or more secret names from [secrets] in config.toml."); err != nil {
			return "", err
		}
	}
	if cmd.Flags().Changed("expose") {
		if o.expose, err = parseNameList("--expose", o.expose, false, "Pass one or more secret names from [secrets] in config.toml."); err != nil {
			return "", err
		}
	}
	if o.setup && o.noSetup {
		return "", &client.UserError{Msg: "--setup-script and --no-setup-script cannot go together", Hint: "Pass one of them.", Code: "flags_conflict", Kind: client.KindUsage}
	}
	if err = validateNewPolicyOpts(cmd, o); err != nil {
		return "", err
	}
	return wl, nil
}

func validateNewPolicyOpts(cmd *cobra.Command, o *newOpts) error {
	var err error
	if o.preset != "" {
		if o.preset, err = client.CheckSandboxPreset(o.preset); err != nil {
			return err
		}
	}
	if cmd.Flags().Changed("allow") {
		if o.allow, err = parseGrantFlagList("--allow", o.allow, "Pass a host such as api.example.com.", grant.CheckOptions{}); err != nil {
			return err
		}
	}
	if cmd.Flags().Changed("deny") {
		if o.deny, err = parseGrantFlagList("--deny", o.deny, "Pass a host such as paste.example.net.", grant.CheckOptions{IsDeny: true}); err != nil {
			return err
		}
	}
	return nil
}

func parseGrantFlagList(flag string, raw []string, hint string, opts grant.CheckOptions) ([]string, error) {
	items, err := parseNameList(flag, raw, false, hint)
	if err != nil {
		return nil, err
	}
	for i, item := range items {
		norm, gerr := client.CheckGrantTarget(item, opts)
		if gerr != nil {
			return nil, gerr
		}
		items[i] = norm
	}
	return items, nil
}

// checkInFlags refuses sandbox-changing flags when joining an existing sandbox
// with `new --in` (isolation spec 6.11).
func checkInFlags(cmd *cobra.Command) error {
	for _, flag := range []string{
		"wall", "downgrade", "preset", "profile", "allow", "deny", "set", "mount", "include", "dir", "old-dir", "mkdir", "worktree", "base",
		"cpus", "memory", "memory-max", "copy", "seed", "seed-dirty",
		"image", "keep-system", "docker", "ssh-key",
		"need", "dry-run", "allow-wake", "machine",
		"setup-script", "no-setup-script", "setup", "no-setup",
	} {
		if cmd.Flags().Changed(flag) {
			shownFlag := flag
			if shownFlag == "old-dir" {
				shownFlag = "dir"
			}
			return &client.UserError{
				Msg:  fmt.Sprintf("--%s cannot be used with --in", shownFlag),
				Hint: "Remove --" + shownFlag + ": a session joining a sandbox inherits the sandbox's wall, folder and policy.",
				Code: "flags_conflict",
				Kind: client.KindUsage,
			}
		}
	}
	return nil
}

func resolveInSession(ctx context.Context, cmd *cobra.Command, conn *client.Conn, hostName, raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if h, rest, ok := strings.Cut(ref, "/"); ok {
		if h != hostName {
			hint := helpOf(cmd)
			if client.ValidHostName(hostName) {
				if rest != "" && !strings.HasPrefix(rest, "-") && whole(rest) && !strings.ContainsAny(rest, "\r\n\x00") {
					hint = fmt.Sprintf("%s new %s --in %s", brand.Name, client.ShellQuote(hostName), client.ShellQuote(rest))
				} else {
					hint = fmt.Sprintf("%s new %s --in <session>", brand.Name, client.ShellQuote(hostName))
				}
			}
			return "", &client.UserError{
				Msg:  fmt.Sprintf("--in %q names host %q, not %q", raw, h, hostName),
				Hint: hint,
				Code: "host_mismatch",
				Kind: client.KindUsage,
			}
		}
		ref = rest
	}
	list, err := listSessions(ctx, conn)
	if err != nil {
		return "", err
	}
	s, err := findIn(cmd, list, ref, hostName) //nolint:contextcheck // its Try: line parses a command line, which builds the command tree and runs nothing
	if err != nil {
		return "", err
	}
	return s.ID, nil
}
