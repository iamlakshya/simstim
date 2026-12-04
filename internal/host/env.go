package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	maxLoginEnvOutput = 2 << 20 // 2 MiB cap for login-shell env capture
	defaultCmdWait    = time.Second
	diagCmdTimeout    = 3 * time.Second
	setupCmdTimeout   = 10 * time.Second
	setupCmdMaxOutput = 64 << 10
)

// runBoundedOutput executes name with args under a 3-second diagnostic
// deadline derived from ctx and captures stdout up to maxBytes, setting
// WaitDelay so descendants holding pipes open cannot hang diagnostics.
func runBoundedOutput(ctx context.Context, maxBytes int, name string, args ...string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, diagCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, name, args...)
	out := newCappedBuffer(maxBytes, nil)
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = defaultCmdWait
	err := cmd.Run()
	return out.Bytes(), err
}

// runBoundedCombinedOutput executes name with args under a 10-second setup/fix
// deadline derived from ctx and captures stdout and stderr together up to
// setupCmdMaxOutput.
func runBoundedCombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, setupCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, name, args...)
	out := newCappedBuffer(setupCmdMaxOutput, nil)
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = defaultCmdWait
	err := cmd.Run()
	return out.Bytes(), err
}

// LoginShell returns the user's login shell.
func LoginShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	if u, err := user.Current(); err == nil {
		if b, err := os.ReadFile("/etc/passwd"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Split(line, ":")
				if len(f) >= 7 && f[0] == u.Username && f[6] != "" {
					return f[6]
				}
			}
		}
	}
	return "/bin/sh"
}

// LoginEnv runs the user's login shell once and returns its environment, the way
// VS Code Remote does. This finds agents installed with nvm, mise, bun or npm.
func LoginEnv(timeout time.Duration) ([]string, error) {
	return LoginEnvContext(context.Background(), timeout)
}

// LoginEnvContext is LoginEnv bounded by ctx as well as timeout.
func LoginEnvContext(ctx context.Context, timeout time.Duration) ([]string, error) {
	shell := LoginShell()
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	tag := strings.ToUpper(brand.Name) + "_ENV_" + hex.EncodeToString(nonce[:])
	startMarker := "__" + tag + "_START__"
	endMarker := "__" + tag + "_END__"
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probe := "printf '%s' " + startMarker + "; env -0 && printf '%s' " + endMarker
	args := []string{"-l", "-i", "-c", probe}
	if strings.HasSuffix(shell, "/sh") || strings.HasSuffix(shell, "/dash") {
		args = []string{"-l", "-c", probe}
	}
	cmd := exec.CommandContext(ctx, shell, args...)
	if devnull, err := os.Open(os.DevNull); err == nil {
		defer devnull.Close()
		cmd.Stdin = devnull
	}
	out := newCappedBuffer(maxLoginEnvOutput, nil)
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.Env = os.Environ()
	// Start the login shell in its own session without a controlling terminal so
	// interactive (-i) shells cannot stop the caller's process group with
	// SIGTTIN/SIGTTOU when invoked from a background job or timeout wrapper.
	// Kill the whole session process group on cancel and after exit, and set
	// WaitDelay so background descendants holding stdout open cannot hang Run.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	_ = cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if out.Overflowed() {
		return nil, errors.New("the login shell produced more output than the environment capture limit")
	}
	if ctx.Err() != nil {
		return nil, errors.New("the login shell took too long to start")
	}
	return parseLoginEnvOutput(out.Bytes(), startMarker, endMarker)
}

func parseLoginEnvOutput(raw []byte, startMarker, endMarker string) ([]string, error) {
	i := bytes.Index(raw, []byte(startMarker))
	if i < 0 {
		return nil, errors.New("could not read the login shell's environment")
	}
	rest := raw[i+len(startMarker):]
	endIdx := bytes.Index(rest, []byte(endMarker))
	if endIdx < 0 {
		return nil, errors.New("the login shell's environment output was truncated")
	}
	payload := rest[:endIdx]
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != 0 {
		return nil, errors.New("the login shell's environment output ended with an incomplete entry")
	}
	var env []string
	for _, kv := range bytes.Split(payload[:len(payload)-1], []byte{0}) {
		if s := string(kv); strings.Contains(s, "=") {
			env = append(env, s)
		}
	}
	return env, nil
}

// dropKeys are removed from the agent's environment: they describe the shell or
// service that ran the resolver, or a multiplexer the agent is not inside.
var dropKeys = map[string]bool{
	"TERM": true, "COLORTERM": true, "TERM_PROGRAM": true, "TERM_PROGRAM_VERSION": true,
	"TMUX": true, "TMUX_PANE": true, "STY": true, "ZELLIJ": true, "ZELLIJ_SESSION_NAME": true,
	"INVOCATION_ID": true, "JOURNAL_STREAM": true, "SYSTEMD_EXEC_PID": true, "MANAGERPID": true,
	"SHLVL": true, "OLDPWD": true, "PWD": true, "_": true,
}

// AgentEnv builds the environment for an agent from the login environment.
func AgentEnv(login []string, set map[string]string) []string {
	out := make([]string, 0, len(login)+len(set))
	for _, kv := range login {
		k, _, _ := strings.Cut(kv, "=")
		if dropKeys[k] || strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		if _, ok := set[k]; ok {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range set {
		if v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// HasTerminfo reports whether the host knows the given TERM.
func HasTerminfo(term string) bool {
	return HasTerminfoContext(context.Background(), term)
}

// HasTerminfoContext is HasTerminfo bounded by ctx and a short timeout.
func HasTerminfoContext(ctx context.Context, term string) bool {
	if term == "" {
		return false
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "infocmp", term)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = defaultCmdWait
	return cmd.Run() == nil
}
