package mutagen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	maxSSHProbeAttempts   = 3
	sshProbeTimeout       = 15 * time.Second
	maxSyncCreateAttempts = 3
)

// sshProbeFunc probes the session's SSH exec path and returns its $HOME and
// $PWD once ssh-proxy answers. Tests replace it.
var sshProbeFunc = probeRemoteSessionPathsOnce

// waitSSHExecReady verifies that the session's ssh-proxy exec path answers a
// cheap remote probe before Mutagen dials the session. It retries a bounded
// number of times without arbitrary sleeping if the session's SSH path is still
// coming up, and returns the probed $HOME and $PWD.
func waitSSHExecReady(ctx context.Context, cfgPath, target string) (home, pwd string, err error) {
	var lastErr error
	for range maxSSHProbeAttempts {
		if ctx.Err() != nil {
			return "", "", fmt.Errorf("wait for session SSH path: %w", ctx.Err())
		}
		h, p, perr := sshProbeFunc(ctx, cfgPath, target)
		if perr == nil {
			return h, p, nil
		}
		lastErr = perr
	}
	return "", "", fmt.Errorf("session SSH path did not answer: %w", lastErr)
}

func probeRemoteSessionPathsOnce(ctx context.Context, cfgPath, target string) (home, pwd string, err error) {
	pctx, cancel := context.WithTimeout(ctx, sshProbeTimeout)
	defer cancel()
	args := sshConfigArgs(cfgPath)
	args = append(args, "-oBatchMode=yes", "-oConnectTimeout=10", target, `printf '%s\n%s\n' "$HOME" "$PWD"`)
	cmd := exec.CommandContext(pctx, "ssh", args...)
	cmd.WaitDelay = mutagenWaitDelay
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if runErr := cmd.Run(); runErr != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return "", "", errors.New(msg)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\r\n"), "\n")
	if len(lines) >= 1 {
		h := strings.TrimSpace(lines[0])
		if strings.HasPrefix(h, "/") && !strings.ContainsAny(h, "\r\n\x00") {
			home = h
		}
	}
	if len(lines) >= 2 {
		p := strings.TrimSpace(lines[1])
		if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n\x00") {
			pwd = p
		}
	}
	return home, pwd, nil
}

// isTransientHandshakeError reports whether a `mutagen sync create` failure
// came from the transient SSH exec-channel / agent handshake race rather than
// a permanent configuration, path or permission failure.
func isTransientHandshakeError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "exec request failed") ||
		strings.Contains(msg, "unable to handshake with agent process")
}

// createSyncWithRetry runs `mutagen sync create` and retries a bounded number
// of times only when Mutagen hits a transient SSH exec-channel or agent
// handshake error, terminating any half-created session between attempts.
func createSyncWithRetry(ctx context.Context, bin string, env []string, name string, createArgs []string) error {
	var lastErr error
	for attempt := range maxSyncCreateAttempts {
		if ctx.Err() != nil {
			return fmt.Errorf("create live sync: %w", ctx.Err())
		}
		err := runMutagen(ctx, syncCreateTimeout, bin, env, createArgs...)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isTransientHandshakeError(err) || attempt+1 >= maxSyncCreateAttempts {
			return lastErr
		}
		_ = runMutagen(ctx, syncTerminateWait, bin, env, "sync", "terminate", name)
	}
	return lastErr
}
