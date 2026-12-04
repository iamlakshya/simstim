package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func policyLockdownCmd() *cobra.Command {
	var hostName, confirm string
	var off, asJSON bool
	cmd := &cobra.Command{
		Use:   "lockdown",
		Short: "Pause session allowances and refuse unknown network destinations",
		Long: "Adds a lockdown layer to every running sandbox (preset locked, unknown deny,\n" +
			"session allows paused while session denies stay in force) and records it on this\n" +
			"laptop and each reached host so later starts receive it too. Pass --off to lift\n" +
			"lockdown after typing lockdown (or passing --confirm=lockdown).",
		Example: "  " + brand.Name + " policy lockdown\n" +
			"  " + brand.Name + " policy lockdown --host my-vps\n" +
			"  " + brand.Name + " policy lockdown --off --confirm=lockdown",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyLockdown(cmd, strings.TrimSpace(hostName), off, confirm, asJSON)
		},
	}
	addHostFlag(cmd, &hostName, "lock down or lift only this host")
	cmd.Flags().BoolVar(&off, "off", false, "lift an active lockdown")
	addConfirm(cmd, &confirm, "with --off, pass lockdown to lift without a prompt")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyLockdown(cmd *cobra.Command, hostName string, off bool, confirm string, asJSON bool) error {
	if !off && confirm != "" {
		return &client.UserError{
			Msg:  "--confirm applies only with --off",
			Hint: lockdownOffHint(hostName),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	st := storeOf(cmd)
	hosts, err := st.LoadHosts()
	if err != nil {
		return err
	}
	if hostName != "" {
		h, err := st.FindHost(hostName)
		if err != nil {
			return fromFlag(err, "host")
		}
		hosts = []client.Host{h}
	}
	if off {
		if err := confirmLockdownOff(cmd, hostName, confirm); err != nil {
			return err
		}
	}
	res, err := appFrom(cmd).engine.ApplyLockdownToHosts(cmd.Context(), hosts, hostName, !off)
	if err != nil {
		return err
	}
	if !off && len(res.Unreached) > 0 {
		first := res.Unreached[0]
		names := strings.Join(res.Unreached, ", ")
		return &client.UserError{
			Msg:  fmt.Sprintf("the lockdown did not reach %s, so its sandboxes still run without it", names),
			Hint: fmt.Sprintf("Run %s policy lockdown again when %s is back, or %s host doctor %s.", brand.Name, client.ShellWord(first), brand.Name, client.ShellWord(first)),
			Code: "policy_unreached",
			Kind: client.KindFailed,
		}
	}
	if asJSON {
		return printJSONCmd(cmd, schema.PolicyLockdownResult{
			V:         schema.Version,
			Enabled:   res.Enabled,
			Hosts:     mapLockdownHostResults(res.Hosts),
			Unreached: res.Unreached,
		})
	}
	totalUpdated := 0
	for _, hr := range res.Hosts {
		totalUpdated += len(hr.Updated)
	}
	if off {
		say(cmd, "Lockdown lifted (%d %s updated).\n", totalUpdated, plural(totalUpdated, "sandbox", "sandboxes"))
		if len(res.Unreached) > 0 {
			say(cmd, "Could not reach %s; lockdown lift will apply at next contact.\n", strings.Join(res.Unreached, ", "))
		}
		return nil
	}
	say(cmd, "Lockdown active (%d %s updated).\n", totalUpdated, plural(totalUpdated, "sandbox", "sandboxes"))
	return nil
}

func lockdownOffHint(hostName string) string {
	if hostName != "" && client.ValidHostName(hostName) {
		return fmt.Sprintf("%s policy lockdown --host %s --off --confirm=lockdown", brand.Name, client.ShellWord(hostName))
	}
	return brand.Name + " policy lockdown --off --confirm=lockdown"
}

func confirmLockdownOff(cmd *cobra.Command, hostName, confirm string) error {
	if confirm != "" {
		if confirm != "lockdown" {
			return &client.UserError{
				Msg:  fmt.Sprintf("--confirm must be %q, got %q", "lockdown", confirm),
				Hint: lockdownOffHint(hostName),
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		return nil
	}
	if !inputOn(cmd) {
		return &client.UserError{
			Msg:  "lifting a lockdown needs the word lockdown, and there is no terminal to type it",
			Hint: lockdownOffHint(hostName),
			Code: "lockdown_confirm",
			Kind: client.KindNeedsAnswer,
		}
	}
	ok, err := prompts(cmd).typedName(cmd.Context(), "Type lockdown to lift the lockdown, or press Enter to keep it:", "lockdown")
	if err != nil {
		return err
	}
	if !ok {
		return cancelled()
	}
	return nil
}
