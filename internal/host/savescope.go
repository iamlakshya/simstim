package host

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// SaveScopeWanted reports whether the image-save converter should run in its
// own transient systemd scope under brand.Slice: yes when a systemd user
// manager runs, no when none runs. It fails closed whenever the user manager's
// private socket exists so the converter never silently runs inside the
// session's own memory-capped service unit.
func SaveScopeWanted(ctx context.Context) (bool, error) {
	return userManagerScopeWanted(ctx)
}

// userManagerScopeWanted reports whether a systemd user manager runs on this
// host and can host a transient scope. It fails closed whenever the user
// manager's private socket exists: systemctl must end in time, close its
// output, and exit with 0 ("running") or 1 ("degraded", "starting", "offline").
func userManagerScopeWanted(ctx context.Context) (bool, error) {
	if _, err := os.Lstat(userManagerSocket()); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("could not look for its systemd user manager: %w", err)
	}
	out, code, err := probeSystemdContext(ctx)
	if err != nil {
		return false, fmt.Errorf("could not ask its systemd user manager whether it runs: %w", err)
	}
	return interpretSystemdRunning(out, code)
}

// interpretSystemdRunning interprets stdout and exit code from
// `systemctl --user is-system-running`. It returns (true, nil) for running,
// degraded, or starting, (false, nil) for offline, and an error for any other
// state or exit code.
func interpretSystemdRunning(out string, code int) (bool, error) {
	// is-system-running exits with 1 for a state other than running, and
	// still prints the state.
	switch state := strings.TrimSpace(out); {
	case code == 0 && state == "running", code == 1 && (state == "degraded" || state == "starting"):
		return true, nil
	case code == 1 && state == "offline": // the manager does not run
		return false, nil
	case state == "":
		return false, fmt.Errorf("could not ask its systemd user manager whether it runs: it gave no state, and exit code %d", code)
	default:
		return false, fmt.Errorf("could not ask its systemd user manager whether it runs: it is %s, with exit code %d", state, code)
	}
}

// SaveScopeUnit names a transient scope for one image-save conversion:
// <name>-save-<8 hex>.scope.
func SaveScopeUnit(saveID string) string {
	short := shortHexToken(saveID)
	if short == "" {
		var b [4]byte
		_, _ = rand.Read(b[:])
		short = hex.EncodeToString(b[:])
	}
	return brand.Name + "-save-" + short + ".scope"
}

// SaveScopeArgv returns systemd-run's command line for an image-save converter
// scope under brand.Slice with its own MemoryMax, MemorySwapMax=0 and
// OOMPolicy=kill, ending with "--" before the jailed command.
func SaveScopeArgv(unit string, memoryMax int64) []string {
	argv := scopeArgv(unit)
	if memoryMax > 0 {
		argv = append(argv,
			"-p", fmt.Sprintf("MemoryMax=%d", memoryMax),
			"-p", "MemorySwapMax=0",
			"-p", "OOMPolicy=kill",
		)
	}
	return append(argv, "--")
}

// StopScope stops a transient systemd user scope and every process left in it,
// escalating to SIGKILL if needed, and returns an error when teardown cannot
// be confirmed.
func StopScope(ctx context.Context, unit string) error {
	if strings.TrimSpace(unit) == "" {
		return nil
	}
	return stopScopeContext(ctx, unit)
}

func shortHexToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) < 8 {
		return ""
	}
	s = s[:8]
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return s
}
