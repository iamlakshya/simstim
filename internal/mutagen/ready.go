package mutagen

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/provider"
)

const (
	maxSSHProbeAttempts    = 3
	sshProbeTimeout        = 15 * time.Second
	maxSyncCreateAttempts  = 3
	maxSSHProbeOutputBytes = 64 << 10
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
	out := provider.NewLimitedBuffer(maxSSHProbeOutputBytes).WithOnOverflow(cancel)
	errb := provider.NewTailBuffer(provider.MaxStderrBytes)
	cmd.Stdout = out
	cmd.Stderr = errb
	if runErr := cmd.Run(); runErr != nil {
		if out.Overflowed() {
			return "", "", fmt.Errorf("SSH probe output exceeded %d bytes", maxSSHProbeOutputBytes)
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return "", "", errors.New(msg)
	}
	if out.Overflowed() {
		return "", "", fmt.Errorf("SSH probe output exceeded %d bytes", maxSSHProbeOutputBytes)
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

func mutagenEnv(dataDir, sshBinDir string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MUTAGEN_DATA_DIRECTORY=") || strings.HasPrefix(kv, "MUTAGEN_SSH_PATH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "MUTAGEN_DATA_DIRECTORY="+dataDir)
	if sshBinDir != "" {
		env = append(env, "MUTAGEN_SSH_PATH="+sshBinDir)
	}
	return env
}

func runMutagen(ctx context.Context, timeout time.Duration, bin string, env []string, args ...string) error {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(rctx, bin, args...)
	cmd.Env = env
	cmd.WaitDelay = mutagenWaitDelay
	out := provider.NewTailBuffer(provider.MaxStderrBytes)
	cmd.Stderr = out
	cmd.Stdout = out
	if err := cmd.Run(); err != nil && (rctx.Err() != nil || !errors.Is(err, exec.ErrWaitDelay)) {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("mutagen %s: %s", strings.Join(args[:min(2, len(args))], " "), msg)
	}
	return nil
}
