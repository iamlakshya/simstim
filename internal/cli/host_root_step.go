package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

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

func askAddRootStepChoice(ctx context.Context, pr *prompter, hostName string) (string, error) {
	prompt := fmt.Sprintf("Run it now with sudo on %s? You type your password into sudo, not into %s. [y/N/p=print] ", hostName, brand.Name)
	for try := 1; ; try++ {
		a, err := pr.ask(ctx, prompt)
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

func shortSHA(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return sum[:12]
}
