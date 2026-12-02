package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

type pendingExec struct {
	req     ExecReq
	created time.Time
}

func (r *runner) registerExec(a ExecReq) *proto.Error {
	if a.ID == "" || len(a.Argv) == 0 || strings.TrimSpace(a.Argv[0]) == "" {
		return &proto.Error{Code: "bad_request", Message: "exec requires id and argv", Hint: "Pass a command after --."}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return &proto.Error{Code: "start_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."}
	}
	now := time.Now()
	for id, p := range r.execs {
		if now.Sub(p.created) > pendingExecTTL {
			delete(r.execs, id)
		}
	}
	if len(r.execs) >= maxPendingExecs {
		return &proto.Error{Code: "busy", Message: "too many pending exec requests", Hint: "Wait for an existing command to start and try again."}
	}
	if _, dup := r.execs[a.ID]; dup {
		return &proto.Error{Code: "bad_request", Message: "duplicate exec id " + a.ID, Hint: "Try again."}
	}
	r.execs[a.ID] = &pendingExec{req: a, created: now}
	return nil
}

func (r *runner) takePendingExec(id string) (ExecReq, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.execs[id]
	if !ok {
		return ExecReq{}, false
	}
	delete(r.execs, id)
	return p.req, true
}

// serveExec dispatches a link.KindExec stream to either the ssh-proxy handler
// (Mode == "ssh" / SSH args set, spec 10.5 & 17.7) or a registered ctl exec
// command using spec 10.2 framing (tag 1 stdout, tag 2 stderr, tag 0 exit).
func (r *runner) serveExec(ctx context.Context, st *link.Stream) {
	defer st.Close()
	var hdr ExecHeader
	if err := st.Header(&hdr); err != nil {
		return
	}
	if hdr.Mode == "ssh" || hdr.SSH != nil {
		r.serveSSHExec(ctx, st, hdr)
		return
	}
	r.serveCtlExec(ctx, st, hdr)
}

const (
	execTimeoutWriteGrace = 200 * time.Millisecond
	execExitWriteTimeout  = 2 * time.Second
)

type execStreamWriter struct {
	st       *link.Stream
	timedOut *atomic.Bool
	mu       sync.Mutex
	failed   atomic.Bool
}

func (w *execStreamWriter) chunk(kind byte, data []byte) error {
	w.mu.Lock()
	if w.timedOut != nil && w.timedOut.Load() {
		_ = w.st.SetWriteDeadline(time.Now().Add(execTimeoutWriteGrace))
	}
	err := api.WriteExecChunk(w.st, kind, data)
	w.mu.Unlock()
	if err != nil {
		w.failed.Store(true)
	}
	return err
}

func (w *execStreamWriter) exit(code int) {
	w.mu.Lock()
	_ = api.WriteExecExit(w.st, code)
	w.mu.Unlock()
}

// serveCtlExec runs one registered non-interactive command over a link.KindExec
// stream using the spec 10.2 framing (tag 1 stdout, tag 2 stderr, tag 0 exit).
func (r *runner) serveCtlExec(ctx context.Context, st *link.Stream, hdr ExecHeader) {
	if hdr.ID == "" {
		_ = api.WriteExecExit(st, 125)
		return
	}
	execCtx, releaseExec, ok := r.beginExec(ctx)
	if !ok {
		_ = api.WriteExecChunk(st, api.ExecRecordStderr, []byte("the sandbox is shutting down\n"))
		_ = api.WriteExecExit(st, 125)
		return
	}
	defer releaseExec()

	req, ok := r.takePendingExec(hdr.ID)
	if !ok {
		_ = api.WriteExecChunk(st, api.ExecRecordStderr, []byte("exec request not registered\n"))
		_ = api.WriteExecExit(st, 125)
		return
	}

	var timedOut atomic.Bool
	sw := &execStreamWriter{st: st, timedOut: &timedOut}
	env := r.execBaseEnv(req.Env)
	cwd := r.resolveExecCwd(req.Cwd)
	exePath, code, err := resolveExecBinary(req.Argv[0], envPath(env), cwd)
	if err != nil {
		_ = sw.chunk(api.ExecRecordStderr, []byte(fmt.Sprintf("%s: %v\n", req.Argv[0], err)))
		sw.exit(code)
		return
	}

	cmd, stdinPipe, stdoutPipe, stderrPipe, startErr := r.startCtlExecCmd(execCtx, exePath, req.Argv, cwd, env)
	if startErr != nil {
		_ = sw.chunk(api.ExecRecordStderr, []byte(fmt.Sprintf("%s: %v\n", req.Argv[0], startErr)))
		sw.exit(classifyExecStartErr(startErr))
		return
	}
	r.runCtlExecSession(execCtx, st, sw, cmd, stdinPipe, stdoutPipe, stderrPipe, req.TimeoutMS, &timedOut)
}

func (r *runner) resolveExecCwd(reqCwd string) string {
	if reqCwd != "" {
		return reqCwd
	}
	r.mu.Lock()
	cwd := r.baseCwd
	r.mu.Unlock()
	return cwd
}

func (r *runner) runCtlExecSession(
	ctx context.Context,
	st *link.Stream,
	sw *execStreamWriter,
	cmd *exec.Cmd,
	stdinPipe io.WriteCloser,
	stdoutPipe, stderrPipe io.ReadCloser,
	timeoutMS int64,
	timedOut *atomic.Bool,
) {
	pid := cmd.Process.Pid
	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()

	// Forward stdin from the stream into the child; CloseWrite from the client
	// cleanly closes stdin without killing the running command.
	stdinDone := make(chan struct{})
	go func() {
		defer close(stdinDone)
		_, _ = io.Copy(stdinPipe, st)
		_ = stdinPipe.Close()
	}()

	var peerGone atomic.Bool
	reaped := make(chan struct{})
	watchDone := r.watchExecControl(ctx, execCtx, st, pid, timeoutMS, reaped, timedOut, &peerGone)

	outWG := startCtlExecOutputPumps(sw, stdoutPipe, stderrPipe)
	outWG.Wait()
	waitErr := cmd.Wait()
	close(reaped)
	r.mu.Lock()
	delete(r.managed, pid)
	r.releaseExecPGIDLocked(pid)
	r.mu.Unlock()

	cancelExec()
	<-watchDone
	_ = st.SetReadDeadline(time.Now())
	_ = stdinPipe.Close()
	<-stdinDone

	if peerGone.Load() || ctx.Err() != nil || sw.failed.Load() {
		_ = st.SetDeadline(time.Now())
		return
	}
	code := 0
	switch {
	case timedOut.Load():
		code = 124
	case waitErr != nil:
		code = exitCodeFromWaitErr(waitErr)
	}
	_ = st.SetWriteDeadline(time.Now().Add(execExitWriteTimeout))
	sw.exit(code)
}

func startCtlExecOutputPumps(sw *execStreamWriter, stdoutPipe, stderrPipe io.ReadCloser) *sync.WaitGroup {
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(pipe io.ReadCloser, kind byte) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := pipe.Read(buf)
			if n > 0 {
				if sw.chunk(kind, buf[:n]) != nil {
					_ = pipe.Close()
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go pump(stdoutPipe, api.ExecRecordStdout)
	go pump(stderrPipe, api.ExecRecordStderr)
	return &wg
}

func (r *runner) watchExecControl(
	parentCtx, execCtx context.Context,
	st *link.Stream,
	pid int,
	timeoutMS int64,
	reaped <-chan struct{},
	timedOut, peerGone *atomic.Bool,
) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		peerCtx, cancelPeer := context.WithCancel(execCtx)
		peerCh := make(chan bool, 1)
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			peerCh <- st.WaitPeerGone(peerCtx)
		}()
		defer func() {
			cancelPeer()
			<-peerDone
		}()
		var timeoutCh <-chan time.Time
		if timeoutMS > 0 {
			timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
			defer timer.Stop()
			timeoutCh = timer.C
		}
		select {
		case <-execCtx.Done():
			if parentCtx.Err() != nil {
				_ = st.SetDeadline(time.Now())
				_ = st.Close()
				killExecGroup(pid, reaped)
			}
		case <-timeoutCh:
			timedOut.Store(true)
			_ = st.SetWriteDeadline(time.Now().Add(execTimeoutWriteGrace))
			killExecGroup(pid, reaped)
		case gone := <-peerCh:
			if gone {
				peerGone.Store(true)
				_ = st.SetDeadline(time.Now())
				_ = st.Close()
				killExecGroup(pid, reaped)
			}
		}
	}()
	return done
}

func (r *runner) startCtlExecCmd(
	ctx context.Context,
	exePath string,
	argv []string,
	cwd string,
	env []string,
) (cmd *exec.Cmd, stdinPipe io.WriteCloser, stdoutPipe, stderrPipe io.ReadCloser, err error) {
	cgFD := -1
	closeCG := func() {}
	if r.opts.MicroVM {
		cgFD, closeCG = openAgentCgroupFD(r.agentCgroupDir())
	}
	defer closeCG()

	build := func(useCgroup bool) (*exec.Cmd, io.WriteCloser, io.ReadCloser, io.ReadCloser, error) {
		c := exec.CommandContext(context.WithoutCancel(ctx), exePath, argv[1:]...)
		c.Args = append([]string{argv[0]}, argv[1:]...)
		c.Dir = cwd
		c.Env = env
		setExecSysProcAttr(c)
		if r.opts.MicroVM {
			setAgentExecCredential(c, r.agentGroups())
			if useCgroup {
				setCmdCgroupFD(c, cgFD)
			}
		}
		in, ierr := c.StdinPipe()
		if ierr != nil {
			return nil, nil, nil, nil, fmt.Errorf("stdin pipe: %w", ierr)
		}
		out, oerr := c.StdoutPipe()
		if oerr != nil {
			_ = in.Close()
			return nil, nil, nil, nil, fmt.Errorf("stdout pipe: %w", oerr)
		}
		errPipe, eerr := c.StderrPipe()
		if eerr != nil {
			_ = in.Close()
			_ = out.Close()
			return nil, nil, nil, nil, fmt.Errorf("stderr pipe: %w", eerr)
		}
		return c, in, out, errPipe, nil
	}

	cmd, stdinPipe, stdoutPipe, stderrPipe, err = build(true)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// Register the child PID under r.mu before unlocking so the PID 1 reaper
	// never reaps it out from under cmd.Wait().
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		return nil, nil, nil, nil, errors.New("the sandbox is shutting down")
	}
	err = cmd.Start()
	if err != nil && hasCmdCgroupFD(cmd) && host.IsCgroupFDUnsupported(err) {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		closeCG()
		if rcmd, rin, rout, rerrPipe, berr := build(false); berr != nil {
			err = berr
		} else if serr := rcmd.Start(); serr == nil {
			cmd, stdinPipe, stdoutPipe, stderrPipe, err = rcmd, rin, rout, rerrPipe, nil
		} else {
			_ = rin.Close()
			_ = rout.Close()
			_ = rerrPipe.Close()
			err = serr
		}
	}
	if err == nil {
		r.managed[cmd.Process.Pid] = struct{}{}
		r.recordExecPGIDLocked(cmd.Process.Pid)
		if r.opts.MicroVM {
			placePIDInAgentCgroup(r.agentCgroupDir(), cmd.Process.Pid)
		}
	}
	r.mu.Unlock()
	if err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		return nil, nil, nil, nil, err
	}
	return cmd, stdinPipe, stdoutPipe, stderrPipe, nil
}

func envPath(env []string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			return v
		}
	}
	return "/usr/local/bin:/usr/bin:/bin"
}

func resolveExecBinary(name, pathEnv, cwd string) (string, int, error) {
	if strings.Contains(name, "/") {
		cand := name
		if !filepath.IsAbs(cand) && cwd != "" {
			cand = filepath.Join(cwd, cand)
		}
		fi, err := os.Stat(cand)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", 127, fmt.Errorf("stat %s: %w", name, err)
			}
			return "", 126, fmt.Errorf("stat %s: %w", name, err)
		}
		if fi.IsDir() {
			return "", 126, errors.New("is a directory")
		}
		if fi.Mode()&0o111 == 0 {
			return "", 126, os.ErrPermission
		}
		return absBestEffort(cand), 0, nil
	}
	var permErr error
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			dir = "."
		}
		if !filepath.IsAbs(dir) && cwd != "" {
			dir = filepath.Join(cwd, dir)
		}
		cand := filepath.Join(dir, name)
		fi, err := os.Stat(cand)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			permErr = errors.New("is a directory")
			continue
		}
		if fi.Mode()&0o111 == 0 {
			permErr = os.ErrPermission
			continue
		}
		return absBestEffort(cand), 0, nil
	}
	if permErr != nil {
		return "", 126, permErr
	}
	return "", 127, exec.ErrNotFound
}

func absBestEffort(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}
