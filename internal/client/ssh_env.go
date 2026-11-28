package client

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// checkUntrustedSetEnv runs `ssh -G` (which connects to nothing) for an
// untrusted host and refuses to connect if SSH config sets any SetEnv line, or
// if `ssh -G` cannot be read completely (isolation spec 14.8.5).
func (s *SSH) checkUntrustedSetEnv(ctx context.Context, opts []string) error {
	if s.Host.Trusted || s.Host.SSH == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "ssh", slices.Concat(opts, []string{"-G", "--", s.Host.SSH})...)
	cmd.WaitDelay = sshWaitDelay
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg := err.Error()
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return &UserError{
			Msg:  fmt.Sprintf("cannot check the SSH config for untrusted host %s: %s", s.Host.Name, msg),
			Hint: "ssh -G " + ShellWord(s.Host.SSH) + " (check that this works first)",
			Code: "ssh_failed",
		}
	}
	vals, err := parseConfigValues(out)
	if err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("cannot read all of what ssh -G prints for untrusted host %s, so it cannot be checked: %v", s.Host.Name, err),
			Hint: "Look for a very long line in your SSH config for " + s.Host.SSH + " (ssh -G " + ShellWord(s.Host.SSH) + " prints it).",
			Code: "ssh_config_read",
		}
	}
	return setenvRisk(s.Host, vals)
}

// setenvRisk refuses connecting to an untrusted host when `ssh -G` reports any
// SetEnv line, because SetEnv can pass laptop environment values to the remote
// host's sshd (isolation spec 14.8.5).
func setenvRisk(h Host, vals map[string][]string) error {
	if h.Trusted || len(vals["setenv"]) == 0 {
		return nil
	}
	lines := make([]string, 0, len(vals["setenv"]))
	for _, v := range vals["setenv"] {
		lines = append(lines, "SetEnv "+v)
	}
	where := "~/.ssh/config"
	if h.SSHConfig != "" {
		where = h.SSHConfig + " or " + where
	}
	what := "that line"
	if len(lines) > 1 {
		what = "those lines"
	}
	return &UserError{
		Msg:  fmt.Sprintf("your SSH config sets environment variables for untrusted host %s: %s", h.Name, strings.Join(lines, ", ")),
		Hint: fmt.Sprintf("Remove %s from the block for %s in %s, or mark %s trusted (%s host set %s trusted=true).", what, h.SSH, where, h.Name, brand.Name, ShellQuote(h.Name)),
		Code: "grant_refused",
		Kind: KindRefused,
	}
}
