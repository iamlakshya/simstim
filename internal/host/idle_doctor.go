package host

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

type powerOffPermission int

const (
	powerOffAllowed powerOffPermission = iota
	powerOffRefused
	powerOffUnknown
)

func probePowerOffPermission(ctx context.Context) (powerOffPermission, string) {
	out, err := runIdleCmd(ctx, "sudo", "-n", "-l", "-l", "systemctl", "poweroff")
	if err == nil {
		return parsePowerOffSudoVerbose(out)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return powerOffRefused, "sudo is not installed"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		low := strings.ToLower(out)
		if out == "" ||
			strings.Contains(low, "password is required") ||
			strings.Contains(low, "not allowed to execute") ||
			strings.Contains(low, "may not run sudo") ||
			strings.Contains(low, "not in the sudoers") ||
			strings.Contains(low, "command not found") {
			return powerOffRefused, out
		}
	}
	if out != "" {
		return powerOffUnknown, out
	}
	return powerOffUnknown, err.Error()
}

// parsePowerOffSudoVerbose inspects verbose `sudo -n -l -l systemctl poweroff`
// output for the matching rule's authentication options. Bare exit code 0 is
// not sufficient because listing follows listpw independently of whether the
// matched command requires a password.
func parsePowerOffSudoVerbose(out string) (powerOffPermission, string) {
	var (
		hasRule    bool
		inCommands bool
		authMode   string
	)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Sudoers entry:"):
			hasRule = true
			inCommands = false
			authMode = ""
		case strings.HasPrefix(line, "Commands:"):
			hasRule = true
			inCommands = true
		case strings.HasPrefix(line, "Matched:"):
			hasRule = true
			inCommands = false
		case strings.HasPrefix(line, "RunAsUsers:"), strings.HasPrefix(line, "RunAsGroups:"):
			hasRule = true
		case !inCommands && strings.HasPrefix(line, "Options:"):
			hasRule = true
			for _, tok := range strings.Split(strings.TrimPrefix(line, "Options:"), ",") {
				switch strings.ToLower(strings.TrimSpace(tok)) {
				case "!authenticate", "nopasswd":
					authMode = "!authenticate"
				case "authenticate", "passwd":
					authMode = "authenticate"
				}
			}
		}
	}
	switch authMode {
	case "!authenticate":
		return powerOffAllowed, ""
	case "authenticate":
		return powerOffRefused, "matching sudo rule requires a password"
	}
	if hasRule {
		return powerOffUnknown, "matching sudo rule does not declare !authenticate"
	}
	return powerOffUnknown, "sudo -n -l -l did not report rule options"
}

// IdleDoctor is the doctor's line about idle stop, or nil when it is off.
func IdleDoctor() []Check {
	d := idleAfter()
	if d == 0 {
		return nil
	}
	fix := "Allow your user `sudo -n systemctl poweroff`, or turn it off with `" + brand.Name + " host set <host> idle=never`."
	switch perm, detail := probePowerOffPermission(context.Background()); perm {
	case powerOffAllowed:
		return []Check{{ID: "idle-stop", Name: "idle stop", OK: true, Detail: fmt.Sprintf("powers off after %s with no client and no working session", d)}}
	case powerOffRefused:
		return []Check{{
			ID:     "idle-stop",
			Name:   "idle stop",
			Detail: fmt.Sprintf("set to %s, but `sudo -n systemctl poweroff` is not allowed without a password, so the host never powers off", d),
			Fix:    fix,
		}}
	default:
		return []Check{{
			ID:     "idle-stop",
			Name:   "idle stop",
			Detail: fmt.Sprintf("set to %s, but could not check `sudo -n systemctl poweroff` permission: %s", d, detail),
			Fix:    fix,
		}}
	}
}
