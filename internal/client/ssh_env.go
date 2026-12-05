package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	maxSSHInspectOutput   = 8 << 20
	maxSSHRunStdout       = 8 << 20
	maxSSHRunStderr       = 64 << 10
	maxVerboseSSHLogBytes = 4 << 20
)

// cappedCancelWriter buffers up to limit bytes; exceeding limit records
// overflow, invokes cancel to stop a runaway child process, and discards
// subsequent writes without blocking the writer pipe.
type cappedCancelWriter struct {
	mu       sync.Mutex
	limit    int64
	cancel   context.CancelFunc
	buf      bytes.Buffer
	overflow bool
}

func (w *cappedCancelWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	var cancelFn context.CancelFunc
	if !w.overflow {
		remain := w.limit - int64(w.buf.Len())
		if int64(len(p)) <= remain {
			_, _ = w.buf.Write(p)
		} else {
			if remain > 0 {
				_, _ = w.buf.Write(p[:remain])
			}
			w.overflow = true
			cancelFn = w.cancel
		}
	}
	w.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return len(p), nil
}

func (w *cappedCancelWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Bytes()
}

func (w *cappedCancelWriter) overflowed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.overflow
}

// tailCapBuffer retains up to the last limit bytes written to it.
type tailCapBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func (t *tailCapBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.limit <= 0 {
		return len(p), nil
	}
	if len(p) >= t.limit {
		t.buf = append(t.buf[:0], p[len(p)-t.limit:]...)
		return len(p), nil
	}
	if excess := len(t.buf) + len(p) - t.limit; excess > 0 {
		copy(t.buf, t.buf[excess:])
		t.buf = t.buf[:len(t.buf)-excess]
	}
	t.buf = append(t.buf, p...)
	return len(p), nil
}

func (t *tailCapBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

func runBoundedCmdOutput(ctx context.Context, cancel context.CancelFunc, cmd *exec.Cmd, maxStdout int64) (stdout []byte, stderr string, overflow bool, err error) {
	out := &cappedCancelWriter{limit: maxStdout, cancel: cancel}
	errb := &tailCapBuffer{limit: maxSSHRunStderr}
	cmd.Stdout = out
	cmd.Stderr = errb
	err = cmd.Run()
	if out.overflowed() && ctx.Err() != nil {
		return out.Bytes(), errb.String(), true, err
	}
	return out.Bytes(), errb.String(), out.overflowed(), err
}

// readBoundedFilePrefix reads at most limit bytes from path without failing if
// the file is larger (for diagnostic logs such as ssh -v output).
func readBoundedFilePrefix(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

func sshOutputTooLargeError(hostName string, limit int64) error {
	return &UserError{
		Msg:  fmt.Sprintf("remote command on %s produced more than %s of output", hostName, formatCopySize(limit)),
		Hint: "Check that your shell login profile on " + ShellQuote(hostName) + " does not print large output on non-interactive SSH commands.",
		Code: "ssh_output_too_large",
	}
}

// runSSHConfigG executes `ssh <opts> -G -- <target>` with a 10-second timeout,
// sshWaitDelay and maxSSHInspectOutput stdout cap so callers share one bounded
// inspection path.
func (s *SSH) runSSHConfigG(ctx context.Context, opts []string) (out []byte, stderr string, overflow bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "ssh", slices.Concat(opts, []string{"-G", "--", s.Host.SSH})...)
	cmd.WaitDelay = sshWaitDelay
	return runBoundedCmdOutput(cctx, cancel, cmd, maxSSHInspectOutput)
}

// inspectSSHConfig runs `ssh -G` (which connects to nothing) with opts and
// parses all resolved SSH config values. Caller cancellation is returned
// directly; other failures carry a UserError with an actionable ssh -G hint.
func (s *SSH) inspectSSHConfig(ctx context.Context, opts []string, subject string) (map[string][]string, error) {
	out, stderr, overflow, err := s.runSSHConfigG(ctx, opts)
	diagCmd := sshGCommand(s.Host.SSH)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if overflow {
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s: ssh -G output for %s exceeded %s, so it cannot be checked", subject, s.Host.Name, formatCopySize(maxSSHInspectOutput)),
			Hint: "Inspect your SSH config for " + CleanPath(s.Host.SSH) + " (" + diagCmd + " prints it).",
			Code: "ssh_config_read",
		}
	}
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s cannot check the SSH config for %s: %s", subject, s.Host.Name, msg),
			Hint: diagCmd + " (check that this works first)",
			Code: "ssh_failed",
		}
	}
	vals, err := parseConfigValues(out)
	if err != nil {
		// A line that is too long to read hides every line after it.
		return nil, &UserError{
			Msg:  fmt.Sprintf("%s cannot read all of what ssh -G prints for %s, so it cannot be checked: %v", subject, s.Host.Name, err),
			Hint: "Look for a very long line in your SSH config for " + CleanPath(s.Host.SSH) + " (" + diagCmd + " prints it).",
			Code: "ssh_config_read",
		}
	}
	return vals, nil
}

// checkUntrustedSetEnv runs `ssh -G` (which connects to nothing) for an
// untrusted host and refuses to connect if SSH config sets any SetEnv line, or
// if `ssh -G` cannot be read completely (isolation spec 14.8.5).
func (s *SSH) checkUntrustedSetEnv(ctx context.Context, opts []string) error {
	if s.Host.Trusted || s.Host.SSH == "" {
		return nil
	}
	vals, err := s.inspectSSHConfig(ctx, opts, "untrusted host guard")
	if err != nil {
		return err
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
