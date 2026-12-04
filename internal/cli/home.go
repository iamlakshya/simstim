package cli

import (
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/tui"
)

// Test seams for launcher invocation.
var (
	runTUILauncher = tui.RunWith
	runTUIDemo     = tui.RunDemoWith
)

func launcherOptions(cmd *cobra.Command) tui.Options {
	ios := ioOf(cmd)
	return tui.Options{
		NoColor: ios.NoColor || boolFlag(cmd, "no-color"),
		In:      ios.InFile(),
		Out:     ios.OutFile(),
		ErrOut:  ios.ErrFile(),
		Local:   onboard.System{Providers: providersOf(cmd)},
		Engine:  appFrom(cmd).engine,
	}
}

// runHome opens the launcher.
func runHome(cmd *cobra.Command) error {
	if err := checkLauncher(cmd, "the launcher", brand.Name+" ls (lists the sessions without input)"); err != nil {
		return err
	}
	return runTUILauncher(cmd.Context(), launcherOptions(cmd))
}

// checkLauncher enforces the input and terminal rules of cli-spec 6.1 before
// an interactive launcher screen opens.
func checkLauncher(cmd *cobra.Command, what, offHint string) error {
	if inputOff(cmd) {
		return &client.UserError{
			Msg:  what + " cannot open with input off",
			Hint: offHint,
			Code: "no_input",
			Kind: client.KindNeedsAnswer,
		}
	}
	if !ioOf(cmd).AllTerminals() {
		return &client.UserError{
			Msg:  what + " needs a terminal",
			Hint: offHint,
			Code: "launcher_no_terminal",
			Kind: client.KindFailed,
		}
	}
	return nil
}
