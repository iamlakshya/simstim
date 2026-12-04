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
	execTimeoutWriteGrace  = 200 * time.Millisecond
	execPostExitDrainGrace = 200 * time.Millisecond
	execExitWriteTimeout   = 2 * time.Second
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

	cmd, stdinPipe, stdoutPipe, stderrPipe, releaseManaged, startErr := r.startCtlExecCmd(execCtx, exePath, req.Argv, cwd, env)
	if startErr != nil {
		_ = sw.chunk(api.ExecRecordStderr, []byte(fmt.Sprintf("%s: %v\n", req.Argv[0], startErr)))
		sw.exit(classifyExecStartErr(startErr))
		return
	}
	r.runCtlExecSession(execCtx, st, sw, cmd, stdinPipe, stdoutPipe, stderrPipe, req.TimeoutMS, &timedOut, releaseManaged)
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
	stdoutPipe, stderrPipe *os.File,
	timeoutMS int64,
	timedOut *atomic.Bool,
	releaseManaged func(),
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
	outDone := make(chan struct{})
	go func() {
		outWG.Wait()
		close(outDone)
	}()

	// Reap the direct child before joining output pumps so a grandchild in a
	// separate session/process group retaining stdout or stderr cannot block
	// wait, exit reporting or shutdown indefinitely.
	waitErr := cmd.Wait()
	close(reaped)
	releaseManaged()

	drainTimer := time.NewTimer(execPostExitDrainGrace)
	select {
	case <-outDone:
		drainTimer.Stop()
	case <-drainTimer.C:
		_ = stdoutPipe.SetReadDeadline(time.Now())
		_ = stderrPipe.SetReadDeadline(time.Now())
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		<-outDone
	}
	_ = stdoutPipe.Close()
	_ = stderrPipe.Close()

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
) (cmd *exec.Cmd, stdinPipe io.WriteCloser, stdoutPipe, stderrPipe *os.File, release func(), err error) {
	var outW, errW *os.File
	cmd, release, err = r.startAgentManagedCmd(func(cgFD int) (*exec.Cmd, func(), error) {
		c := exec.CommandContext(context.WithoutCancel(ctx), exePath, argv[1:]...)
		c.Args = append([]string{argv[0]}, argv[1:]...)
		c.Dir = cwd
		c.Env = env
		setExecSysProcAttr(c)
		if r.opts.MicroVM {
			setAgentExecCredential(c, r.agentGroups())
			if cgFD >= 0 {
				setCmdCgroupFD(c, cgFD)
			}
		}
		in, ierr := c.StdinPipe()
		if ierr != nil {
			return nil, nil, fmt.Errorf("stdin pipe: %w", ierr)
		}
		or, ow, oerr := os.Pipe()
		if oerr != nil {
			_ = in.Close()
			return nil, nil, fmt.Errorf("stdout pipe: %w", oerr)
		}
		er, ew, eerr := os.Pipe()
		if eerr != nil {
			_ = in.Close()
			_ = or.Close()
			_ = ow.Close()
			return nil, nil, fmt.Errorf("stderr pipe: %w", eerr)
		}
		c.Stdout = ow
		c.Stderr = ew
		stdinPipe, stdoutPipe, stderrPipe = in, or, er
		outW, errW = ow, ew
		cleanup := func() {
			_ = in.Close()
			_ = or.Close()
			_ = ow.Close()
			_ = er.Close()
			_ = ew.Close()
		}
		return c, cleanup, nil
	}, true, true)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	_ = outW.Close()
	_ = errW.Close()
	return cmd, stdinPipe, stdoutPipe, stderrPipe, release, nil
}

func envPath(env []string) string {
	if v, ok := envLookupOK(env, "PATH"); ok {
		return v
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
