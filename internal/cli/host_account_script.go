package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func parseAccountScriptFlag(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "print":
		return mode, nil
	default:
		return "", &client.UserError{
			Msg:  fmt.Sprintf("--account-script must be print, not %q", raw),
			Hint: "Pass --account-script print.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
}

// checkAccountScriptFlags refuses connection, persistence and output flags that
// --account-script print does not connect or save to honour.
func checkAccountScriptFlags(cmd *cobra.Command) error {
	for _, flag := range []string{
		"root-step",
		"nitro-slots",
		"separate-accounts",
		"host-key",
		"ssh-config",
		"label",
		"yes",
		"provider-script",
		"wake",
		"floor",
		"images",
		"no-sandbox",
		"trusted",
		"json",
	} {
		if cmd.Flags().Changed(flag) {
			return &client.UserError{
				Msg:  "--account-script cannot be combined with --" + flag,
				Hint: brand.Name + " host add my-vps --account-script print",
				Code: "bad_flag",
				Kind: client.KindUsage,
			}
		}
	}
	return nil
}

func runHostAddAccountScript(cmd *cobra.Command, args []string) error {
	if err := checkAccountScriptFlags(cmd); err != nil {
		return err
	}
	if len(args) == 0 {
		return &client.UserError{
			Msg:  "host add --account-script print needs a host name",
			Hint: brand.Name + " host add my-vps --account-script print",
			Code: "missing_name",
			Kind: client.KindUsage,
		}
	}
	hostName := args[0]
	if !client.ValidHostName(hostName) {
		hint := "Use letters, digits, dots, dashes and underscores."
		if strings.EqualFold(hostName, client.HostAuto) || strings.HasPrefix(hostName, "-") {
			hint = "Pick another name."
		}
		return &client.UserError{Msg: fmt.Sprintf("%q cannot name a host", hostName), Hint: hint, Code: "bad_name", Kind: client.KindUsage}
	}
	return printHostAccountScript(cmd, hostName, args)
}

func accountFromHostAddArgs(args []string) (string, error) {
	if len(args) < 2 {
		return brand.Name, nil
	}
	target := strings.TrimSpace(args[1])
	if len(target) >= 6 && strings.EqualFold(target[:6], "ssh://") {
		target = target[6:]
	}
	user, addr, hasAt := strings.Cut(target, "@")
	if !hasAt {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("SSH target %q must name an account as <account>@<address>", args[1]),
			Hint: fmt.Sprintf("Pass <account>@<address> (for example worker@203.0.113.10), or omit the target to use %s.", brand.Name),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if user == "" {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("empty account name in SSH target %q", args[1]),
			Hint: fmt.Sprintf("Pass <account>@<address>, or omit the target to use %s.", brand.Name),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if strings.TrimSpace(addr) == "" {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("missing address in SSH target %q", args[1]),
			Hint: fmt.Sprintf("Pass <account>@<address> (for example %s@203.0.113.10).", user),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return user, nil
}

func printHostAccountScript(cmd *cobra.Command, hostName string, args []string) error {
	account, err := accountFromHostAddArgs(args)
	if err != nil {
		return err
	}
	if account == "root" {
		return &client.UserError{
			Msg:  "the restricted account cannot be root",
			Hint: fmt.Sprintf("Pass a non-root account such as %s@<address>, or omit the target to use %s.", brand.Name, brand.Name),
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	plan, err := client.BuildAccountScript(hostName, account)
	if err != nil {
		return &client.UserError{
			Msg:  fmt.Sprintf("account name %q is not a valid Linux user name", account),
			Hint: "Use lower-case letters, digits, underscores and hyphens, starting with a letter or underscore (at most 32 characters).",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if _, err := io.WriteString(cmd.OutOrStdout(), plan.Script); err != nil {
		return fmt.Errorf("write account setup script: %w", err)
	}
	fileName := client.AccountScriptFileName(hostName)
	errW := cmd.ErrOrStderr()
	fmt.Fprintf(errW, "Account setup script for %s (account %s, SHA-256 %s).\n", plan.HostName, plan.Account, shortSHA(plan.ScriptSHA256))
	fmt.Fprintf(errW, "  Save it to %s, review it, copy it to the machine, and run as root:\n", fileName)
	fmt.Fprintf(errW, "    sudo sh %s /path/to/id_ed25519.pub\n", client.ShellQuote(fileName))
	fmt.Fprintf(errW, "  It writes an exact undo script to %s before changing anything.\n", plan.UndoPath)
	return nil
}
