package guest

import (
	"os"

	"github.com/iamlakshya/simstim/internal/wall/process"
)

// applyWallLandlock applies the process-wall Landlock ruleset if passed via
// environment, before wall-init attaches to fd 3 or reads any link frames
// (reuse.md Part A §1).
func applyWallLandlock() error {
	cfg, ok, err := process.LandlockFromEnv()
	if !ok {
		return nil
	}
	if err != nil {
		return err
	}
	envVar := process.LandlockEnvVar()
	_ = os.Unsetenv(envVar)
	if err := process.ApplyLandlock(cfg); err != nil {
		return err
	}
	return reexecAfterLandlock(withoutEnvVar(os.Environ(), envVar))
}
