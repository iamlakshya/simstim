package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/pty"
)

// Output stream tags carried in the first byte of proto.TOutput frames for
// ssh-exec (matching spec 10.2's exec stream: 1 stdout, 2 stderr).
const (
	SSHStreamStdout byte = 1
	SSHStreamStderr byte = 2
)

// execProcess serializes process-group signals against reaping so no signal
// can race with cmd.Wait recycling the PID.
type execProcess struct {
	mu     sync.Mutex
	proc   *os.Process
	reaped bool
}

func (p *execProcess) markReaping() {
	p.mu.Lock()
	p.reaped = true
	p.mu.Unlock()
}

func (p *execProcess) killGroup() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reaped || p.proc == nil || p.proc.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-p.proc.Pid, syscall.SIGKILL)
}

func (p *execProcess) signalPayload(payload []byte) {
	sig, ok := parseSSHSignal(payload)
	if !ok {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reaped || p.proc == nil || p.proc.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-p.proc.Pid, sig)
}

// RunSSHExec runs one command or an ephemeral interactive shell inside session
// id's workspace for ssh-proxy (spec 17.7). It speaks proto frames over in and
// out so that stdout, stderr, stdin EOF, window resizes, signals and the exit
// status stay separate over any Transport.
func RunSSHExec(id string, in io.Reader, out io.Writer) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	if !validID(id) {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	m, err := LoadManifest(id)
	if err != nil {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if isWalled(m) {
		return UserError("forbidden",
			fmt.Sprintf("session %s runs inside a wall, so host ssh-exec is refused", id),
			"Update the client so exec runs inside the sandbox through the supervisor.")
	}
	in, out, cleanupStdio := prepareBridgeStdio(in, out)
	defer cleanupStdio()
	r := bufio.NewReaderSize(in, 64<<10)
	w := proto.NewWriter(out)
	req, args, err := readSSHExecStart(r, w)
	if err != nil {
		return err
	}
	defer clear(args.Env)

	var login []string
	if len(m.Env) == 0 {
		login, err = LoginEnv(10 * time.Second)
		if err != nil {
			login = os.Environ()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := buildSSHExecCmd(ctx, m, login, args)
	clear(args.Env)
	return ServeSSHExecCmd(cmd, cancel, req.ID, args, in, r, w, ExecHooks{
		InterruptOutput: func() bool { return interruptWriter(out) },
	})
}

// ExecHooks lets guest init coordinate child PID tracking with its PID 1
// reaper, rebuild a fresh context-bound *exec.Cmd on unsupported
// CLONE_INTO_CGROUP fallback, interrupt blocked output writes on drain timeout,
// and close the link stream once TEnded is written.
type ExecHooks struct {
	Start           func(start func() (int, error)) error
	RebuildNoCgroup func() *exec.Cmd
	Reaped          func(pid int)
	AfterEnd        func()
	InterruptOutput func() bool
}

// ServeSSHExecCmd runs cmd with PTY or pipe framing over r and w using the
// ssh-exec proto stream format (used on unwalled hosts and inside guest init).
func ServeSSHExecCmd(cmd *exec.Cmd, cancel context.CancelFunc, reqID uint64, args api.SSHExecArgs, rawIn io.Reader, r *bufio.Reader, w *proto.Writer, hooks ExecHooks) error {
	if args.PTY {
		return runSSHExecPTY(cmd, cancel, reqID, args, rawIn, r, w, hooks)
	}
	return runSSHExecPipe(cmd, cancel, reqID, rawIn, r, w, hooks)
}

func readSSHExecStart(r *bufio.Reader, w *proto.Writer) (proto.Request, api.SSHExecArgs, error) {
	f, err := proto.Read(r)
	if err != nil {
		return proto.Request{}, api.SSHExecArgs{}, err
	}
	if f.Type != proto.TRequest {
		return proto.Request{}, api.SSHExecArgs{}, errors.New("ssh-exec: expected start request")
	}
	var req proto.Request
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return proto.Request{}, api.SSHExecArgs{}, fmt.Errorf("ssh-exec: decode request: %w", err)
	}
	var args api.SSHExecArgs
	if len(req.Args) > 0 {
		if err := json.Unmarshal(req.Args, &args); err != nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: false, Error: UserError("bad_request", err.Error(), "Update the client.")})
			return proto.Request{}, api.SSHExecArgs{}, fmt.Errorf("ssh-exec: decode args: %w", err)
		}
	}
	return req, args, nil
}

func buildSSHExecCmd(ctx context.Context, m *Manifest, login []string, args api.SSHExecArgs) *exec.Cmd {
	shell := LoginShell()
	if shell == "" {
		shell = "/bin/sh"
	}
	var cmd *exec.Cmd
	if args.Command != "" {
		cmd = exec.CommandContext(ctx, shell, "-c", args.Command)
	} else {
		cmd = exec.CommandContext(ctx, shell, "-l")
	}
	workDir := m.Cwd
	if workDir == "" {
		workDir, _ = os.UserHomeDir()
	}
	cmd.Dir = workDir
	var base []string
	if len(m.Env) > 0 {
		base = slices.Clone(m.Env)
	} else {
		base = AgentEnv(login, nil)
	}
	cmd.Env = overlaySSHExecEnv(base, args.Env, args.Term)
	return cmd
}

func overlaySSHExecEnv(base []string, extra map[string]string, term string) []string {
	overrides := make(map[string]string, len(extra)+1)
	for k, v := range extra {
		if !validEnvKey(k) || strings.HasPrefix(k, brand.EnvPrefix()) || strings.ContainsRune(v, 0) {
			continue
		}
		overrides[k] = v
	}
	if term != "" {
		overrides["TERM"] = term
	}
	if len(overrides) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := overrides[k]; replaced {
			continue
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func runSSHExecPTY(cmd *exec.Cmd, cancel context.CancelFunc, reqID uint64, args api.SSHExecArgs, rawIn io.Reader, r *bufio.Reader, w *proto.Writer, hooks ExecHooks) error {
	cols, rows := clampExecSize(args.Cols, args.Rows)
	var ptmx *os.File
	start := func() (int, error) {
		var started *exec.Cmd
		var serr error
		ptmx, started, serr = startSSHExecPTY(cmd, &pty.Winsize{Cols: cols, Rows: rows}, hooks.RebuildNoCgroup)
		if serr != nil {
			return 0, fmt.Errorf("start ssh-exec PTY: %w", serr)
		}
		cmd = started
		return cmd.Process.Pid, nil
	}
	var err error
	if hooks.Start != nil {
		err = hooks.Start(start)
	} else {
		_, err = start()
	}
	if err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: false, Error: UserError("exec_failed", err.Error(), "Check the command and try again.")})
		return err
	}
	pid := cmd.Process.Pid
	ph := &ptyHandle{f: ptmx}
	defer ph.close()
	ep := &execProcess{proc: cmd.Process}
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: true}); err != nil {
		ep.killGroup()
		cancel()
		_ = cmd.Wait()
		if hooks.Reaped != nil {
			hooks.Reaped(pid)
		}
		return err
	}

	outErrCh := make(chan error, 1)
	go pumpSSHStream(ptmx, w, SSHStreamStdout, true, &ph.closed, outErrCh)

	inW := newExecInputWriter(ph.write, nil)
	inDone := make(chan struct{})
	inputErrCh := make(chan error, 1)
	onOverflow := func(oerr error) {
		_ = w.WriteJSON(proto.TError, oerr)
		select {
		case inputErrCh <- oerr:
		default:
		}
	}
	go pumpSSHPTYInput(r, ph, inW, ep, cancel, onOverflow, inDone)

	waitCh := make(chan error, 1)
	go func() { waitCh <- waitExecProcess(cmd, ep) }()

	interruptOut := func() bool {
		if hooks.InterruptOutput != nil {
			return hooks.InterruptOutput()
		}
		return interruptWriter(w.Underlying())
	}
	var (
		waitErr error
		pumpErr error
	)
	select {
	case waitErr = <-waitCh:
		if hooks.Reaped != nil {
			hooks.Reaped(pid)
		}
		pumpErr = drainPTYOutput(outErrCh, ph, interruptOut)
	case perr := <-outErrCh:
		pumpErr = perr
		if pumpErr != nil {
			ep.killGroup()
			cancel()
			ph.close()
		}
		waitErr = <-waitCh
		if hooks.Reaped != nil {
			hooks.Reaped(pid)
		}
	}
	ph.close()
	inW.abort()
	if pumpErr != nil {
		finishExecInput(rawIn, inDone, hooks.AfterEnd)
		return pumpErr
	}
	err = w.WriteJSON(proto.TEnded, endedFromWait(waitErr))
	finishExecInput(rawIn, inDone, hooks.AfterEnd)
	select {
	case ierr := <-inputErrCh:
		if err == nil {
			err = ierr
		}
	default:
	}
	return err
}

func clampExecSize(cols, rows int) (uint16, uint16) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return clampCols(cols), clampRows(rows)
}

func runSSHExecPipe(cmd *exec.Cmd, cancel context.CancelFunc, reqID uint64, rawIn io.Reader, r *bufio.Reader, w *proto.Writer, hooks ExecHooks) error {
	var stdin io.WriteCloser
	var stdout, stderr io.ReadCloser
	start := func() (int, error) {
		var started *exec.Cmd
		var serr error
		started, stdin, stdout, stderr, serr = startSSHExecPipe(cmd, hooks.RebuildNoCgroup)
		if serr != nil {
			return 0, serr
		}
		cmd = started
		return cmd.Process.Pid, nil
	}
	var err error
	if hooks.Start != nil {
		err = hooks.Start(start)
	} else {
		_, err = start()
	}
	if err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: false, Error: UserError("exec_failed", err.Error(), "Check the command and try again.")})
		return fmt.Errorf("start ssh-exec command: %w", err)
	}
	pid := cmd.Process.Pid
	ep := &execProcess{proc: cmd.Process}
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: true}); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		ep.killGroup()
		cancel()
		_ = cmd.Wait()
		if hooks.Reaped != nil {
			hooks.Reaped(pid)
		}
		return err
	}

	var pipeClosing atomic.Bool
	closePipes := func() {
		pipeClosing.Store(true)
		_ = stdout.Close()
		_ = stderr.Close()
	}
	defer closePipes()

	outErrCh := make(chan error, 1)
	errErrCh := make(chan error, 1)
	go pumpSSHStream(stdout, w, SSHStreamStdout, false, &pipeClosing, outErrCh)
	go pumpSSHStream(stderr, w, SSHStreamStderr, false, &pipeClosing, errErrCh)

	inW := newExecInputWriter(
		func(b []byte) error {
			if _, werr := stdin.Write(b); werr != nil {
				return fmt.Errorf("write ssh-exec stdin: %w", werr)
			}
			return nil
		},
		func() { _ = stdin.Close() },
	)
	inDone := make(chan struct{})
	inputErrCh := make(chan error, 1)
	onOverflow := func(oerr error) {
		_ = w.WriteJSON(proto.TError, oerr)
		select {
		case inputErrCh <- oerr:
		default:
		}
	}
	go pumpSSHPipeInput(r, inW, ep, cancel, onOverflow, inDone)

	waitCh := make(chan error, 1)
	go func() { waitCh <- waitExecProcess(cmd, ep) }()

	interruptOut := func() bool {
		if hooks.InterruptOutput != nil {
			return hooks.InterruptOutput()
		}
		return interruptWriter(w.Underlying())
	}
	waitErr, pumpErr := awaitExecPipe(waitCh, outErrCh, errErrCh, func() {
		ep.killGroup()
		cancel()
		closePipes()
	}, closePipes, interruptOut)
	if hooks.Reaped != nil {
		hooks.Reaped(pid)
	}
	closePipes()
	inW.abort()
	if pumpErr != nil {
		finishExecInput(rawIn, inDone, hooks.AfterEnd)
		return pumpErr
	}
	err = w.WriteJSON(proto.TEnded, endedFromWait(waitErr))
	finishExecInput(rawIn, inDone, hooks.AfterEnd)
	select {
	case ierr := <-inputErrCh:
		if err == nil {
			err = ierr
		}
	default:
	}
	return err
}

func waitExecProcess(cmd *exec.Cmd, ep *execProcess) error {
	waited := false
	if cmd.Process != nil {
		waited = waitBeforeReap(cmd.Process.Pid)
	}
	if waited {
		ep.markReaping()
	}
	err := cmd.Wait()
	if !waited {
		ep.markReaping()
	}
	if err != nil {
		return fmt.Errorf("wait ssh-exec process: %w", err)
	}
	return nil
}

func writeTaggedOutput(w *proto.Writer, tag byte, data []byte) error {
	payload := make([]byte, 1+len(data))
	payload[0] = tag
	copy(payload[1:], data)
	return w.Write(proto.TOutput, payload)
}

func endedFromWait(err error) proto.Ended {
	if err == nil {
		return proto.Ended{ExitCode: 0}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			sig := ws.Signal()
			return proto.Ended{ExitCode: 128 + int(sig), Signal: sig.String()}
		}
		return proto.Ended{ExitCode: ee.ExitCode()}
	}
	return proto.Ended{ExitCode: 1}
}

func parseSSHSignal(payload []byte) (syscall.Signal, bool) {
	var ev api.SSHSignalEvent
	if json.Unmarshal(payload, &ev) != nil || ev.Signal == "" {
		return 0, false
	}
	name := strings.TrimPrefix(strings.ToUpper(ev.Signal), "SIG")
	switch name {
	case "INT":
		return syscall.SIGINT, true
	case "TERM":
		return syscall.SIGTERM, true
	case "HUP":
		return syscall.SIGHUP, true
	case "KILL":
		return syscall.SIGKILL, true
	case "QUIT":
		return syscall.SIGQUIT, true
	case "ALRM":
		return syscall.SIGALRM, true
	case "USR1":
		return syscall.SIGUSR1, true
	case "USR2":
		return syscall.SIGUSR2, true
	default:
		return 0, false
	}
}
