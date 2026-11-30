package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
)

func handleAddRootStep(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn **client.Conn, h *client.Host, p api.CapProbe, plan client.RootStepPlan, opts hostAddOpts, log *onboard.Log) (bool, string, string, error) {
	untrusted := !h.Trusted || client.IsSharedHost(*h)
	mode, shown, err := resolveAddRootStepMode(w, pr, h, p, plan, opts, untrusted)
	if err != nil {
		return false, "", "", err
	}
	switch mode {
	case "skip":
		fmt.Fprintf(w, "  Skipped root step on %s; keeping level %s.\n", h.Name, plan.NowLevel)
		return false, "skip", "", nil
	case "print":
		path, err := writeAddRootStepFile(w, h.Name, plan)
		return false, "print", path, err
	case "run":
		applied, err := runAddRootStep(ctx, w, pr, s, conn, h, p, plan, opts, untrusted, shown, log)
		if !applied && err == nil {
			return false, "skip", "", nil
		}
		return applied, "run", "", err
	default:
		return false, "", "", nil
	}
}

func rootStepHintCmd(opts hostAddOpts) string {
	if strings.TrimSpace(opts.commandName) != "" {
		return opts.commandName
	}
	return "host add"
}

func rootStepPrintHint(hostName string, opts hostAddOpts) string {
	extra := ""
	if opts.separateAccounts {
		extra = " --separate-accounts"
	}
	return fmt.Sprintf("%s %s %s%s --root-step print", brand.Name, rootStepHintCmd(opts), client.ShellQuote(hostName), extra)
}

func runAddRootStep(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn **client.Conn, h *client.Host, p api.CapProbe, plan client.RootStepPlan, opts hostAddOpts, untrusted, shown bool, log *onboard.Log) (bool, error) {
	printHint := rootStepPrintHint(h.Name, opts)
	if untrusted && !h.IsSessionMachine() {
		ok, err := confirmUntrustedRootStep(w, pr, h, printHint, opts.installYes, plan, &shown)
		if err != nil || !ok {
			return false, err
		}
	}
	if !p.Sudo {
		return false, &client.UserError{
			Msg:  h.Name + " has no sudo for the root step",
			Hint: printHint,
			Code: "no_sudo",
			Kind: client.KindFailed,
		}
	}
	interactive := pr != nil && pr.on && !opts.installYes
	if !interactive && !p.SudoPasswordless {
		return false, &client.UserError{
			Msg:  h.Name + " needs a sudo password, so non-interactive --root-step run cannot run it",
			Hint: printHint,
			Code: "sudo_password_required",
			Kind: client.KindFailed,
		}
	}
	if !shown {
		printAddRootStepPlan(w, h.Name, plan)
	}
	fmt.Fprintf(w, "  Running root step on %s (SHA-256 %s)…\n", h.Name, shortSHA(plan.ScriptSHA256))
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
	rerr := client.RunRootApplyScriptWithHint(rctx, *h, s, plan, interactive, printHint)
	rcancel()
	if rerr != nil {
		return false, rerr
	}
	log.Add("applied root step on %s", h.Name)
	for i, st := range plan.Steps {
		fmt.Fprintf(w, "  ✓ %d/%d %s\n", i+1, len(plan.Steps), st.ID)
	}
	if plan.NeedsReboot {
		fmt.Fprintf(w, "  Access starts after the next reboot of %s.\n", h.Name)
		return true, nil
	}
	redialCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	stopSSHMaster(redialCtx, *h)
	if fresh, derr := client.Dial(redialCtx, *h, true); derr == nil {
		(*conn).Close()
		*conn = fresh
	}
	return true, nil
}

func confirmUntrustedRootStep(w io.Writer, pr *prompter, h *client.Host, printHint string, installYes bool, plan client.RootStepPlan, shown *bool) (bool, error) {
	hostName := h.Name
	shared := client.IsSharedHost(*h)
	if pr == nil || !pr.on || installYes {
		msg := hostName + " is untrusted, so its owner runs the root step"
		if shared {
			msg = hostName + " is a shared host, so its owner runs the root step"
		}
		return false, &client.UserError{
			Msg:  msg,
			Hint: printHint,
			Code: "root_step_refused",
			Kind: client.KindRefused,
		}
	}
	if !*shown {
		printAddRootStepPlan(w, hostName, plan)
		*shown = true
	}
	prompt := fmt.Sprintf("%s is untrusted. Type %s to run the root step with sudo, or press Enter to skip it:", hostName, hostName)
	if shared {
		prompt = fmt.Sprintf("%s is a shared host. Type %s to run the root step with sudo, or press Enter to skip it:", hostName, hostName)
	}
	ok, err := pr.typedName(prompt, hostName)
	if err != nil {
		return false, err
	}
	if !ok {
		fmt.Fprintf(w, "  Skipped root step on %s; keeping level %s.\n", hostName, plan.NowLevel)
		return false, nil
	}
	return true, nil
}

func resolveAddRootStepMode(w io.Writer, pr *prompter, h *client.Host, p api.CapProbe, plan client.RootStepPlan, opts hostAddOpts, untrusted bool) (mode string, shown bool, err error) {
	if opts.rootStepMode != "" {
		return opts.rootStepMode, false, nil
	}
	if untrusted || !p.Sudo || p.Started > 0 || opts.installYes || pr == nil || !pr.on {
		return "print", false, nil
	}
	printAddRootStepPlan(w, h.Name, plan)
	choice, err := askAddRootStepChoice(pr, h.Name)
	return choice, true, err
}

func printAddRootStepPlan(w io.Writer, hostName string, plan client.RootStepPlan) {
	fmt.Fprintf(w, "\nOne step needs root on %s. It does only this:\n", hostName)
	for i, st := range plan.Steps {
		tag := ""
		if st.MachineWide {
			tag = " (machine-wide)"
		}
		cmdLines := strings.Split(st.Command, "\n")
		fmt.Fprintf(w, "  %d %-16s %s%s\n", i+1, st.ID, cmdLines[0], tag)
		for _, line := range cmdLines[1:] {
			fmt.Fprintf(w, "    %-16s %s\n", "", line)
		}
		fmt.Fprintf(w, "    %-16s Why: %s\n", "", st.Why)
		if st.Undo != "" {
			undoLines := strings.Split(st.Undo, "\n")
			fmt.Fprintf(w, "    %-16s Undo: %s\n", "", undoLines[0])
			for _, line := range undoLines[1:] {
				fmt.Fprintf(w, "    %-16s       %s\n", "", line)
			}
		}
	}
	hasLauncher := false
	for _, st := range plan.Steps {
		if st.ID == "launcher" {
			hasLauncher = true
			break
		}
	}
	if hasLauncher {
		fmt.Fprintf(w, "  The script is %.1f KB, SHA-256 %s. It adds no daemon, package, port or setuid program (one argument-less sudoers line for the launcher).\n",
			float64(len(plan.Script))/1024, shortSHA(plan.ScriptSHA256))
	} else {
		fmt.Fprintf(w, "  The script is %.1f KB, SHA-256 %s. It adds no daemon, package, port or setuid program.\n",
			float64(len(plan.Script))/1024, shortSHA(plan.ScriptSHA256))
	}
	if plan.UndoPath != "" {
		fmt.Fprintf(w, "  It leaves an undo script in %s.\n", plan.UndoPath)
	}
}

func askAddRootStepChoice(pr *prompter, hostName string) (string, error) {
	prompt := fmt.Sprintf("Run it now with sudo on %s? You type your password into sudo, not into %s. [y/N/p=print] ", hostName, brand.Name)
	for try := 1; ; try++ {
		a, err := pr.ask(prompt)
		if err != nil {
			return "", err
		}
		switch strings.ToLower(a) {
		case "", "n", "no":
			return "skip", nil
		case "y", "yes":
			return "run", nil
		case "p", "print":
			return "print", nil
		}
		if try == 3 {
			return "", pr.cancel()
		}
		fmt.Fprintln(pr.out, "Type y, n or p, or press Enter to skip.")
	}
}

func writeAddRootStepFile(w io.Writer, hostName string, plan client.RootStepPlan) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		dir = os.TempDir()
	}
	path, sha, err := client.WriteRootStepScript(dir, hostName, plan.Script)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(w, "\nThe root step needs the machine's owner. It is in %s (SHA-256 %s).\n", path, shortSHA(sha))
	fmt.Fprintf(w, "  Ask them to run: sudo sh %s\n", client.ShellQuote(path))
	return path, nil
}

func shortSHA(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return sum[:12]
}
