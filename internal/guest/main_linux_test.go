//go:build linux

package guest

import (
	"fmt"
	"os"
	"testing"

	"github.com/iamlakshya/simstim/internal/host"
)

// TestMain lets Linux guest tests re-exec the test binary as the host helper
// for `wall-init` and `holder` (and for opt-in live bwrap proofs) without
// rebuilding cmd/host inside individual tests.
func TestMain(m *testing.M) {
	if handled := runGuestHelperSubcommand(os.Args[1:]); handled {
		os.Exit(0)
	}
	if os.Getenv(liveGuestModeEnv) == "1" {
		if err := runLiveGuestInsideBwrap(); err != nil {
			fmt.Fprintf(os.Stderr, "live guest failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runGuestHelperSubcommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "wall-init":
		if err := RunArgs(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return true
	case "holder":
		if len(args) != 2 {
			return false
		}
		if err := host.RunHolder(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return true
	default:
		return false
	}
}
