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

func runAddRootStep(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn **client.Conn, h *client.Host, p api.CapProbe, plan client.RootStepPlan, opts hostAddOpts, untrusted, shown bool, log *onboard.Log) (bool, error) {
	if untrusted && !h.IsSessionMachine() {
		ok, err := confirmUntrustedRootStep(w, pr, h.Name, plan, &shown)
		if err != nil || !ok {
			return false, err
		}
	}
	interactive := pr != nil && pr.on && !opts.installYes
	if !interactive && !p.SudoPasswordless {
		return false, &client.UserError{
			Msg:  h.Name + " needs a sudo password, so non-interactive --root-step run cannot run it",
			Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, client.ShellQuote(h.Name)),
			Code: "sudo_password_required",
			Kind: client.KindFailed,
		}
	}
	if !p.Sudo {
		return false, &client.UserError{
			Msg:  h.Name + " has no sudo for the root step",
			Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, client.ShellQuote(h.Name)),
			Code: "no_sudo",
			Kind: client.KindFailed,
		}
	}
	if !shown {
		printAddRootStepPlan(w, h.Name, plan)
	}
	fmt.Fprintf(w, "  Running root step on %s (SHA-256 %s)…\n", h.Name, shortSHA(plan.ScriptSHA256))
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
	rerr := client.RunRootApplyScript(rctx, *h, s, plan, interactive)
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

func confirmUntrustedRootStep(w io.Writer, pr *prompter, hostName string, plan client.RootStepPlan, shown *bool) (bool, error) {
	if pr == nil || !pr.on {
		return false, &client.UserError{
			Msg:  hostName + " is untrusted, so its owner runs the root step",
			Hint: fmt.Sprintf("%s host add %s --root-step print", brand.Name, client.ShellQuote(hostName)),
			Code: "root_step_refused",
			Kind: client.KindRefused,
		}
	}
	if !*shown {
		printAddRootStepPlan(w, hostName, plan)
		*shown = true
	}
	ok, err := pr.typedName(fmt.Sprintf("%s is untrusted. Type %s to run the root step with sudo, or press Enter to skip it:", hostName, hostName), hostName)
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
		fmt.Fprintf(w, "  %d %-16s %s%s\n", i+1, st.ID, st.Command, tag)
		fmt.Fprintf(w, "    %-16s Why: %s\n", "", st.Why)
		if st.Undo != "" {
			fmt.Fprintf(w, "    %-16s Undo: %s\n", "", st.Undo)
		}
	}
	fmt.Fprintf(w, "  The script is %.1f KB, SHA-256 %s. It adds no daemon, package, port or setuid program.\n",
		float64(len(plan.Script))/1024, shortSHA(plan.ScriptSHA256))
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
