package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

// ShellOptions configures opening a shell session inside a session's sandbox
// (or on the host for unwalled sessions). Shared between `shell` CLI and the
// launcher's `session: shell` action (cli-spec 15.2).
type ShellOptions struct {
	New      bool
	Name     string
	Cols     int
	Rows     int
	Settings Settings
}

// FindShellSession returns the newest alive child shell session in target's
// sandbox, or false if none is running (isolation spec 6.11). Matching only
// child sessions (SandboxOf == rootID) avoids mistaking a primary session
// started with a custom command (-- <cmd>) for an interactive sandbox shell.
func FindShellSession(list []Session, target Session) (Session, bool) {
	rootID := target.SandboxOf
	if rootID == "" {
		rootID = target.ID
	}
	var best Session
	found := false
	for _, s := range list {
		if s.Agent != "shell" || !s.Alive || Ended(s) || s.SandboxOf != rootID {
			continue
		}
		if !found || s.CreatedAt.After(best.CreatedAt) {
			best = s
			found = true
		}
	}
	return best, found
}

// UnwalledShellArgs builds NewArgs for opening a host shell beside an unwalled
// session, carrying Wall="none", Downgrade=true, and the host/session floor
// metadata so G9 records the downgrade, shows !, and emits wall_downgraded.
func UnwalledShellArgs(h Host, target Session, opts ShellOptions) NewArgs {
	floor, from := "", ""
	if target.Wall != nil {
		floor = strings.TrimSpace(target.Wall.Floor)
		from = strings.TrimSpace(target.Wall.DowngradedFrom)
	}
	if floor == "" || from == "" {
		df, dfrom := DowngradeForNoneName(h, api.LevelNone)
		if floor == "" {
			floor = df
		}
		if from == "" {
			from = dfrom
		}
	}
	return SessionArgs(NewArgs{
		Agent:          "shell",
		Cwd:            target.Cwd,
		Name:           opts.Name,
		Wall:           api.LevelNone,
		Downgrade:      true,
		WallFloor:      floor,
		DowngradedFrom: from,
	}, opts.Cols, opts.Rows, opts.Settings)
}

// OpenStreamOp opens a dedicated bridge connection on h for a streaming bridge
// op (such as "exec", "sftp" or "port.reverse" per isolation spec 10.5). After
// receiving an OK TResponse, it switches the connection to an internal/link
// session (Guest side with BridgeOpener and AllowVersionMismatch) and returns
// the session plus a cleanup function that tears down the link and process.
func OpenStreamOp(ctx context.Context, h Host, interactive bool, op, requiredFeature string, args, respOut any) (*link.Session, func(), error) {
	rt, err := routeTo(ctx, h, interactive)
	if err != nil {
		return nil, nil, err
	}
	proc, r, err := startBridgeOpWithOptions(ctx, rt.t, h, op, requiredFeature, args, respOut)
	if err != nil {
		return nil, nil, err
	}

	pconn := &procNetConn{proc: proc, br: r}
	ls := link.New(pconn, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
	})
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ls.Close()
			_ = pconn.Close()
		})
	}
	return ls, cleanup, nil
}

// Exec runs a one-shot non-interactive command inside a walled session on h
// over a dedicated streaming bridge connection (isolation spec 6.11, 10.2,
// 10.5). It demultiplexes stdout and stderr into the given writers and returns
// the command's exit code (or 125 on pre-command / stream failures).
func Exec(ctx context.Context, h Host, args api.ExecArgs, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	var resp api.ExecResponse
	dialCtx, dialCancel := context.WithTimeout(ctx, 60*time.Second)
	ls, cleanup, err := OpenStreamOp(dialCtx, h, false, api.OpExec, "spawn", args, &resp)
	dialCancel()
	if err != nil {
		return 125, err
	}
	defer cleanup()

	acceptCtx, acceptCancel := context.WithTimeout(ctx, 15*time.Second)
	st, err := ls.Accept(acceptCtx)
	acceptCancel()
	if err != nil {
		return 125, fmt.Errorf("accept exec stream: %w", err)
	}
	defer func() { _ = st.Close() }()

	// When ctx cancels (e.g. Ctrl+C), close the stream both ways immediately
	// so the supervisor closes the guest stream and kills the command.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = st.Close()
		cleanup()
	})
	defer stopCancel()

	stopStdin := startOwnedStdinPump(st, st.CloseWrite, stdin)
	defer stopStdin()

	code, err := api.ReadExecStream(st, stdout, stderr)
	stopStdin()
	if err != nil {
		if ctx.Err() != nil {
			return 130, ctx.Err()
		}
		return 125, err
	}
	return code, nil
}

// RunSessionExec runs one non-interactive command inside session s on host h
// through the session's exec backend (the supervisor's link stream for walled
// sessions, or `<helper> ssh-exec` for unwalled sessions), streaming stdout,
// stderr and optional stdin, and returning the command's exit code (spec 17.6).
func RunSessionExec(ctx context.Context, h Host, s *Session, command string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return RunSessionExecWithEnv(ctx, h, s, command, nil, stdin, stdout, stderr)
}

// RunSessionExecWithEnv is RunSessionExec with additional environment variables
// (such as non-TTY session `--env` and allowed `--secret` values) overlaid on
// the session's environment for this exec invocation.
func RunSessionExecWithEnv(ctx context.Context, h Host, s *Session, command string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if s == nil {
		return 1, errors.New("missing session")
	}
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return 1, err
	}
	backend := &SessionSSHBackend{
		Host:      h,
		SessionID: s.ID,
		Transport: t,
		Walled:    api.IsWalled(s.Wall),
	}
	es, err := backend.StartExec(ctx, api.SSHExecArgs{
		Command: command,
		PTY:     false,
		Env:     env,
	})
	if err != nil {
		return 1, err
	}
	return runExecStream(ctx, es, stdin, stdout, stderr)
}

func runExecStream(ctx context.Context, es sshserve.ExecStream, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	defer es.Close()

	stopCtx := context.AfterFunc(ctx, func() {
		_ = es.Signal("TERM")
		_ = es.Close()
	})
	defer stopCtx()

	stopStdin := startOwnedStdinPump(es.Stdin(), es.Stdin().Close, stdin)
	defer stopStdin()

	var (
		errMu   sync.Mutex
		pumpErr error
	)
	failPump := func(streamName string, err error, src io.Reader) {
		errMu.Lock()
		if pumpErr == nil {
			pumpErr = fmt.Errorf("write %s: %w", streamName, err)
		}
		errMu.Unlock()
		if c, ok := src.(io.Closer); ok {
			_ = c.Close()
		}
		_ = es.Signal("TERM")
		_ = es.Close()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		dst := stdout
		if dst == nil {
			dst = io.Discard
		}
		if _, err := io.Copy(dst, es.Stdout()); err != nil {
			failPump("stdout", err, es.Stdout())
		}
	}()
	go func() {
		defer wg.Done()
		dst := stderr
		if dst == nil {
			dst = io.Discard
		}
		if _, err := io.Copy(dst, es.Stderr()); err != nil {
			failPump("stderr", err, es.Stderr())
		}
	}()

	code, waitErr := es.Wait()
	stopStdin()
	wg.Wait()

	if ctx.Err() != nil {
		if waitErr != nil {
			return code, waitErr
		}
		return code, ctx.Err()
	}
	errMu.Lock()
	perr := pumpErr
	errMu.Unlock()
	if perr != nil {
		return 1, perr
	}
	return code, waitErr
}

// startOwnedStdinPump copies src into dst in an owned goroutine and returns a
// stop function that interrupts the read where supported (via SetReadDeadline
// for pollable files/connections or Close for io.PipeReader) and joins the
// goroutine before returning.
func startOwnedStdinPump(dst io.Writer, closeWrite func() error, src io.Reader) func() {
	if src == nil {
		if closeWrite != nil {
			_ = closeWrite()
		}
		return func() {}
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStdinUntilStop(dst, closeWrite, src, stopCh)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			if closeWrite != nil {
				_ = closeWrite()
			}
			interruptStdinReader(src, done)
		})
	}
}

func copyStdinUntilStop(dst io.Writer, closeWrite func() error, src io.Reader, stopCh <-chan struct{}) {
	buf := make([]byte, 32<<10)
	for {
		if isClosed(stopCh) {
			return
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if isClosed(stopCh) {
				return
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && closeWrite != nil {
				_ = closeWrite()
			}
			return
		}
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func interruptStdinReader(src io.Reader, done <-chan struct{}) {
	if dl, ok := src.(interface{ SetReadDeadline(time.Time) error }); ok {
		if dl.SetReadDeadline(time.Now()) == nil {
			<-done
			_ = dl.SetReadDeadline(time.Time{})
			return
		}
	}
	if pr, ok := src.(*io.PipeReader); ok {
		_ = pr.Close()
		<-done
		return
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func readFrameCtx(ctx context.Context, r *bufio.Reader, onCancel func()) (proto.Frame, error) {
	type res struct {
		f   proto.Frame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := proto.Read(r)
		ch <- res{f, err}
	}()
	select {
	case <-ctx.Done():
		if onCancel != nil {
			onCancel()
		}
		<-ch
		return proto.Frame{}, ctx.Err()
	case x := <-ch:
		return x.f, x.err
	}
}
