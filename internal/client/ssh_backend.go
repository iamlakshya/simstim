package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
	"github.com/iamlakshya/simstim/internal/proto"
)

const maxDialPortReplyBytes = 64 << 10

// sftpCloseWait bounds how long openSFTPOn waits for the helper process to
// exit after closing stdin before killing and reaping it. Tests shorten it.
var sftpCloseWait = 5 * time.Second

var errDialPortReplyTooLarge = errors.New("dial-port reply exceeded size limit")

// procRWC wraps a Transport Proc's stdin/stdout as an io.ReadWriteCloser with
// CloseWrite support for SFTP and port splicing.
type procRWC struct {
	proc       Proc
	r          io.Reader
	cancelLife context.CancelFunc
}

func (p *procRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }             //nolint:wrapcheck // io.ReadWriteCloser pass-through
func (p *procRWC) Write(b []byte) (int, error) { return p.proc.Stdin().Write(b) } //nolint:wrapcheck // io.ReadWriteCloser pass-through
func (p *procRWC) CloseWrite() error           { return p.proc.Stdin().Close() }  //nolint:wrapcheck // io.ReadWriteCloser pass-through
func (p *procRWC) Close() error {
	if p.cancelLife != nil {
		p.cancelLife()
	}
	_ = p.proc.Stdin().Close()
	p.proc.Kill()
	_ = p.proc.Wait()
	return nil
}

// OpenSFTP opens a pkg/sftp client to session id on host h through the host's
// Transport (`<helper> sftp <id>`). The returned closer shuts down the remote
// process as well as the SFTP client.
func OpenSFTP(ctx context.Context, h Host, sessionID string) (*sftp.Client, io.Closer, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return nil, nil, err
	}
	return openSFTPOn(ctx, t, h, sessionID, false)
}

// OpenStageSFTP opens a pkg/sftp client rooted at session id's private staging
// directory (`<helper> sftp --stage <id>`) so the client can upload copy-in
// files and seed bundles before start or after a boot-time restore.
func OpenStageSFTP(ctx context.Context, h Host, sessionID string) (*sftp.Client, io.Closer, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return nil, nil, err
	}
	return openSFTPOn(ctx, t, h, sessionID, true)
}

func openSFTPOn(ctx context.Context, t Transport, h Host, sessionID string, stage bool) (*sftp.Client, io.Closer, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ver := storeFromContext(ctx).HelperVersionContext(ctx)
	remote := RemoteHelper(ver) + " sftp " + ShellQuote(sessionID)
	if stage {
		remote = RemoteHelper(ver) + " sftp --stage " + ShellQuote(sessionID)
	}
	var (
		proc       Proc
		cancelLife context.CancelFunc
		err        error
	)
	if stage {
		proc, err = t.Start(ctx, remote)
	} else {
		proc, cancelLife, err = startTransportProc(ctx, t, remote)
	}
	if err != nil {
		return nil, nil, err
	}
	stdin := &onceWriteCloser{WriteCloser: proc.Stdin()}
	var killOnce sync.Once
	killProc := func() {
		killOnce.Do(func() {
			if cancelLife != nil {
				cancelLife()
			}
			_ = stdin.Close()
			proc.Kill()
		})
	}
	stopHandshake := context.AfterFunc(ctx, killProc)
	sc, err := newBoundedSFTPClientPipe(proc.Stdout(), stdin)
	handshakeStopped := !stopHandshake()
	if err != nil {
		killProc()
		_ = proc.Wait()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		rawStderr := proc.Stderr()
		if hkErr := storeFromContext(ctx).hostKeyChangedError(h, rawStderr); hkErr != nil {
			return nil, nil, hkErr
		}
		msg := tailStderr(rawStderr)
		if msg != "" {
			return nil, nil, &UserError{
				Msg:  fmt.Sprintf("could not open SFTP on %s: %s", h.Name, CleanLine(msg)),
				Hint: brand.Name + " host add " + ShellWord(h.Name) + " (updates the helper)",
				Code: "sftp_failed",
			}
		}
		return nil, nil, fmt.Errorf("open SFTP on %s: %w", h.Name, err)
	}
	if handshakeStopped && ctx.Err() != nil {
		unregisterSFTPReadDirGuard(sc)
		killProc()
		_ = sc.Close()
		_ = proc.Wait()
		return nil, nil, ctx.Err()
	}
	stopStage := func() bool { return true }
	if stage {
		stopStage = context.AfterFunc(ctx, killProc)
	}
	closer := newSFTPCloser(ctx, sc, proc, stage, stopStage, cancelLife, killProc)
	return sc, closer, nil
}

// onceWriteCloser makes Close idempotent so sftp.Client.Close and killProc can
// share a raw *os.File stdin pipe (from exec.Cmd.StdinPipe) without triggering
// os.ErrClosed double-close failures.
type onceWriteCloser struct {
	io.WriteCloser
	once sync.Once
	err  error
}

func (o *onceWriteCloser) Close() error {
	o.once.Do(func() {
		o.err = o.WriteCloser.Close()
	})
	return o.err
}

func newSFTPCloser(ctx context.Context, sc *sftp.Client, proc Proc, stage bool, stopStage func() bool, cancelLife context.CancelFunc, killProc func()) io.Closer {
	var (
		closeOnce sync.Once
		closeErr  error
	)
	return closeFunc(func() error {
		closeOnce.Do(func() {
			defer stopStage()
			unregisterSFTPReadDirGuard(sc)
			scDone := make(chan error, 1)
			go func() {
				scDone <- sc.Close()
			}()
			grace := min(250*time.Millisecond, sftpCloseWait)
			var cancelCh <-chan struct{}
			if stage {
				grace = sftpCloseWait
				cancelCh = ctx.Done()
			}
			// Wait for sc.Close() to finish reading proc.Stdout() before calling
			// proc.Wait() so exec.Cmd.Wait() never violates StdoutPipe's contract.
			cerr, scFinished := finishSFTPClientClose(ctx, scDone, cancelCh, grace, stage, killProc)
			waitSFTPProc(proc, cancelCh, grace, killProc)
			if !scFinished {
				cerr = <-scDone
			}
			if cancelLife != nil {
				cancelLife()
			}
			if cerr != nil {
				closeErr = fmt.Errorf("close SFTP client: %w", cerr)
			}
		})
		return closeErr
	})
}

func finishSFTPClientClose(ctx context.Context, scDone <-chan error, cancelCh <-chan struct{}, grace time.Duration, stage bool, killProc func()) (error, bool) {
	if stage && ctx.Err() != nil {
		killProc()
		return waitSFTPClose(scDone, nil, 500*time.Millisecond)
	}
	cerr, ok := waitSFTPClose(scDone, cancelCh, grace)
	if ok {
		return cerr, true
	}
	killProc()
	return waitSFTPClose(scDone, nil, 500*time.Millisecond)
}

func waitSFTPClose(scDone <-chan error, cancelCh <-chan struct{}, grace time.Duration) (error, bool) {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case cerr := <-scDone:
		return cerr, true
	case <-cancelCh:
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func waitSFTPProc(proc Proc, cancelCh <-chan struct{}, grace time.Duration, killProc func()) {
	waitDone := make(chan struct{})
	go func() {
		_ = proc.Wait()
		close(waitDone)
	}()
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-waitDone:
	case <-cancelCh:
		killProc()
		<-waitDone
	case <-timer.C:
		killProc()
		<-waitDone
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// SessionSSHBackend connects sshserve (ssh-proxy) to one session on host h
// through the host's Transport. When Walled is true, SFTP and exec run inside
// the sandbox through the supervisor's link streams (spec 10.5, 17.7).
type SessionSSHBackend struct {
	Host      Host
	SessionID string
	Transport Transport
	Walled    bool
}

// OpenSFTP opens SFTP inside the sandbox (when Walled) or starts
// `<helper> sftp <id>` over the host transport.
func (b *SessionSSHBackend) OpenSFTP(ctx context.Context) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.Walled {
		rwc, err := openWalledSFTPStream(ctx, b.Transport, b.Host, b.SessionID)
		if err != nil {
			return nil, fmt.Errorf("open walled SFTP for %s/%s: %w", b.Host.Name, b.SessionID, err)
		}
		return rwc, nil
	}
	remote := RemoteHelper(storeFromContext(ctx).HelperVersionContext(ctx)) + " sftp " + ShellQuote(b.SessionID)
	proc, cancelLife, err := startProcWithHandshakeCtx(ctx, b.Transport, remote)
	if err != nil {
		return nil, err
	}
	return &procRWC{proc: proc, r: proc.Stdout(), cancelLife: cancelLife}, nil
}

// startProcWithHandshakeCtx starts remote so a cancelled handshake context
// interrupts setup while allowing an established stream to outlive setup ctx.
func startProcWithHandshakeCtx(ctx context.Context, t Transport, remote string) (Proc, context.CancelFunc, error) {
	return startTransportProc(ctx, t, remote)
}

// DialPort opens a granted loopback port stream through the supervisor (when
// Walled, spec 17.7 and 7.4) or starts `<helper> dial-port <id> <host> <port>`
// over the host transport for unwalled sessions.
func (b *SessionSSHBackend) DialPort(ctx context.Context, host string, port uint32) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.Walled {
		rwc, err := openWalledPortStream(ctx, b.Transport, b.Host, b.SessionID, port)
		if err != nil {
			var ue *UserError
			if errors.As(err, &ue) {
				msg := CleanLine(ue.Msg)
				if ue.Hint != "" {
					msg += ". Try: " + CleanLine(ue.Hint)
				}
				if ue.Code == "port_not_granted" || ue.Code == "forbidden" {
					return nil, &sshserve.ProhibitedError{Msg: msg}
				}
				return nil, errors.New(msg)
			}
			return nil, err
		}
		return rwc, nil
	}
	remote := RemoteHelper(storeFromContext(ctx).HelperVersionContext(ctx)) + " dial-port " + ShellQuote(b.SessionID) + " " + ShellQuote(host) + " " + strconv.FormatUint(uint64(port), 10)
	proc, cancelLife, err := startProcWithHandshakeCtx(ctx, b.Transport, remote)
	if err != nil {
		return nil, err
	}
	var killOnce sync.Once
	killProc := func() {
		killOnce.Do(func() {
			cancelLife()
			_ = proc.Stdin().Close()
			proc.Kill()
		})
	}
	stopCancel := context.AfterFunc(ctx, killProc)
	abort := func() {
		stopCancel()
		killProc()
		_ = proc.Wait()
	}

	br := bufio.NewReaderSize(proc.Stdout(), 32<<10)
	line, err := readLimitedLine(br, maxDialPortReplyBytes, errDialPortReplyTooLarge, "read dial-port reply")
	stoppedEarly := !stopCancel()
	if err != nil {
		abort()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("dial-port failed: %w", err)
	}
	if stoppedEarly && ctx.Err() != nil {
		abort()
		return nil, ctx.Err()
	}
	var rep api.DialPortReply
	if err := json.Unmarshal(line, &rep); err != nil {
		abort()
		return nil, fmt.Errorf("read dial-port reply: %w", err)
	}
	if !rep.OK {
		abort()
		return nil, errors.New(CleanLine(rep.Error))
	}
	return &procRWC{proc: proc, r: br, cancelLife: cancelLife}, nil
}

// StartExec starts exec inside the sandbox through the supervisor (when
// Walled) or `<helper> ssh-exec <id>` over the host transport, returning an
// ExecStream that separates stdout, stderr, stdin EOF, resizes, signals and
// exit status.
func (b *SessionSSHBackend) StartExec(ctx context.Context, args api.SSHExecArgs) (sshserve.ExecStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.Walled {
		es, err := startWalledExec(ctx, b.Transport, b.Host, b.SessionID, args)
		if err != nil {
			return nil, fmt.Errorf("start walled exec for %s/%s: %w", b.Host.Name, b.SessionID, err)
		}
		return es, nil
	}
	remote := RemoteHelper(storeFromContext(ctx).HelperVersionContext(ctx)) + " ssh-exec " + ShellQuote(b.SessionID)
	proc, cancelLife, err := startProcWithHandshakeCtx(ctx, b.Transport, remote)
	if err != nil {
		return nil, err
	}
	var killOnce sync.Once
	killProc := func() {
		killOnce.Do(func() {
			cancelLife()
			_ = proc.Stdin().Close()
			proc.Kill()
		})
	}
	stopCancel := context.AfterFunc(ctx, killProc)
	abort := func() {
		stopCancel()
		killProc()
		_ = proc.Wait()
	}

	w := proto.NewWriter(proc.Stdin())
	r := bufio.NewReaderSize(proc.Stdout(), 64<<10)
	rawArgs, err := json.Marshal(args)
	if err != nil {
		abort()
		return nil, fmt.Errorf("encode ssh-exec args: %w", err)
	}
	if err := w.WriteJSONCtx(ctx, proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: rawArgs}); err != nil {
		abort()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := readExecStartResponse(ctx, r, killProc, "ssh-exec", b.Host.Name); err != nil {
		abort()
		return nil, err
	}
	if !stopCancel() && ctx.Err() != nil {
		abort()
		return nil, ctx.Err()
	}

	return newRemoteExecStream(r, w, killProc, func() error {
		_ = proc.Wait()
		return nil
	}), nil
}
