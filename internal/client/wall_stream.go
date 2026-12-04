package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// procNetConn adapts a Transport Proc and its buffered stdout reader to
// net.Conn for internal/link over a dedicated bridge connection (spec 10.5).
type procNetConn struct {
	proc       Proc
	br         *bufio.Reader
	cancelLife context.CancelFunc
	closeOnce  sync.Once
}

func (p *procNetConn) Read(b []byte) (int, error)  { return p.br.Read(b) }            //nolint:wrapcheck // net.Conn pass-through
func (p *procNetConn) Write(b []byte) (int, error) { return p.proc.Stdin().Write(b) } //nolint:wrapcheck // net.Conn pass-through
func (p *procNetConn) Close() error {
	p.closeOnce.Do(func() {
		if p.cancelLife != nil {
			p.cancelLife()
		}
		_ = p.proc.Stdin().Close()
		done := make(chan struct{})
		go func() {
			_ = p.proc.Wait()
			close(done)
		}()
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			p.proc.Kill()
			<-done
		}
	})
	return nil
}
func (p *procNetConn) LocalAddr() net.Addr              { return pipeAddr("client") }
func (p *procNetConn) RemoteAddr() net.Addr             { return pipeAddr("bridge") }
func (p *procNetConn) SetDeadline(time.Time) error      { return nil }
func (p *procNetConn) SetReadDeadline(time.Time) error  { return nil }
func (p *procNetConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type streamRWC struct {
	st     *link.Stream
	closer io.Closer
	once   sync.Once
}

func (s *streamRWC) Read(b []byte) (int, error)  { return s.st.Read(b) }
func (s *streamRWC) Write(b []byte) (int, error) { return s.st.Write(b) }
func (s *streamRWC) CloseWrite() error           { return s.st.CloseWrite() }
func (s *streamRWC) Close() error {
	var err error
	s.once.Do(func() {
		if cerr := s.closer.Close(); cerr != nil {
			err = fmt.Errorf("close bridge stream: %w", cerr)
		}
	})
	return err
}

// OpenSessionSFTP opens a pkg/sftp client to session s on host h. For walled
// sessions it opens an SFTP link stream through the supervisor (spec 10.5,
// 21.1); for unwalled sessions it runs `<helper> sftp <id>`.
func OpenSessionSFTP(ctx context.Context, h Host, s *Session) (*sftp.Client, io.Closer, error) {
	return openSessionSFTP(ctx, h, s, false)
}

// OpenSessionSFTPForRead opens a pkg/sftp client to session s on host h,
// allowing stopped or exited walled sessions to serve persisted StateDirs over
// a short-lived temporary sandbox (no agent, no network, no secrets; decision 0067).
func OpenSessionSFTPForRead(ctx context.Context, h Host, s *Session) (*sftp.Client, io.Closer, error) {
	return openSessionSFTP(ctx, h, s, true)
}

func openSessionSFTP(ctx context.Context, h Host, s *Session, allowStopped bool) (*sftp.Client, io.Closer, error) {
	if s == nil {
		return nil, nil, errors.New("missing session")
	}
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return nil, nil, err
	}
	return openSessionSFTPOnOpts(ctx, t, h, s, allowStopped)
}

func openSessionSFTPOnOpts(ctx context.Context, t Transport, h Host, s *Session, allowStopped bool) (*sftp.Client, io.Closer, error) {
	if !api.IsWalled(s.Wall) {
		return openSFTPOn(ctx, t, h, s.ID, false)
	}
	st, closer, err := openBridgeStream(ctx, t, h, api.OpSFTP, api.SessionStreamArgs{ID: s.ID, AllowStopped: allowStopped}, link.KindSFTP)
	if err != nil {
		return nil, nil, err
	}
	stopHandshake := context.AfterFunc(ctx, func() { _ = closer.Close() })
	sc, err := newBoundedSFTPClientPipe(st, st)
	handshakeStopped := !stopHandshake()
	if err != nil {
		_ = closer.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("open SFTP in sandbox on %s: %w", h.Name, err)
	}
	if handshakeStopped && ctx.Err() != nil {
		unregisterSFTPReadDirGuard(sc)
		_ = sc.Close()
		_ = closer.Close()
		return nil, nil, ctx.Err()
	}
	var (
		closeOnce sync.Once
		closeErr  error
	)
	allClose := closeFunc(func() error {
		closeOnce.Do(func() {
			unregisterSFTPReadDirGuard(sc)
			scDone := make(chan error, 1)
			go func() {
				scDone <- sc.Close()
			}()
			var lerr error
			timer := time.NewTimer(250 * time.Millisecond)
			defer timer.Stop()
			select {
			case cerr := <-scDone:
				lerr = closer.Close()
				if cerr != nil {
					closeErr = fmt.Errorf("close SFTP client: %w", cerr)
					return
				}
			case <-timer.C:
				lerr = closer.Close()
				if cerr := <-scDone; cerr != nil {
					closeErr = fmt.Errorf("close SFTP client: %w", cerr)
					return
				}
			}
			if lerr != nil {
				closeErr = fmt.Errorf("close sandbox SFTP stream: %w", lerr)
			}
		})
		return closeErr
	})
	return sc, allClose, nil
}

func openWalledSFTPStream(ctx context.Context, t Transport, h Host, sessionID string) (io.ReadWriteCloser, error) {
	st, closer, err := openBridgeStream(ctx, t, h, api.OpSFTP, api.SessionStreamArgs{ID: sessionID}, link.KindSFTP)
	if err != nil {
		return nil, err
	}
	return &streamRWC{st: st, closer: closer}, nil
}

func openWalledPortStream(ctx context.Context, t Transport, h Host, sessionID string, port uint32) (io.ReadWriteCloser, error) {
	st, closer, err := openBridgeStream(ctx, t, h, api.OpPort, api.PortStreamArgs{ID: sessionID, Port: int(port)}, link.KindPort)
	if err != nil {
		return nil, err
	}
	return &streamRWC{st: st, closer: closer}, nil
}

// OpenSSHPresence opens a lightweight "ssh.open" bridge stream for a walled
// session so the supervisor records ssh_open in audit.jsonl, keeps idle_stop
// aware of the editor, and marks the session row with "ssh" until Close is
// called or the proxy process exits (spec 17.7).
func OpenSSHPresence(ctx context.Context, t Transport, h Host, sessionID string) (io.Closer, error) {
	bs, err := startBridgeOp(ctx, t, h, api.OpSSHOpen, api.SessionStreamArgs{ID: sessionID})
	if err != nil {
		return nil, err
	}
	proc, br := bs.proc, bs.br
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, br)
		_ = proc.Wait()
	}()
	var (
		kaCancel context.CancelFunc
		kaDone   chan struct{}
	)
	if bs.keepAlive > 0 {
		var kaCtx context.Context
		kaCtx, kaCancel = context.WithCancel(context.WithoutCancel(ctx))
		kaDone = make(chan struct{})
		go func() {
			defer close(kaDone)
			ticker := time.NewTicker(bs.keepAlive)
			defer ticker.Stop()
			ping := []byte{1, 0, 0, 0, byte(proto.TPing)}
			for {
				select {
				case <-kaCtx.Done():
					return
				case <-done:
					return
				case <-ticker.C:
					if _, werr := proc.Stdin().Write(ping); werr != nil {
						return
					}
				}
			}
		}()
	}
	var once sync.Once
	return closeFunc(func() error {
		once.Do(func() {
			closePresenceBridge(proc, bs.cancelLife, kaCancel, done, kaDone, 2*time.Second)
		})
		return nil
	}), nil
}

func closeProcStdin(proc Proc) {
	if proc == nil || proc.Stdin() == nil {
		return
	}
	if d, ok := proc.Stdin().(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now())
	}
	_ = proc.Stdin().Close()
}

func closePresenceBridge(proc Proc, cancelLife, kaCancel context.CancelFunc, done, kaDone <-chan struct{}, timeout time.Duration) {
	if kaCancel != nil {
		kaCancel()
	}
	if cancelLife != nil {
		cancelLife()
	}
	closeProcStdin(proc)
	waitAll := make(chan struct{})
	go func() {
		defer close(waitAll)
		<-done
		if kaDone != nil {
			<-kaDone
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waitAll:
	case <-timer.C:
		proc.Kill()
		<-waitAll
	}
}

func startWalledExec(ctx context.Context, t Transport, h Host, sessionID string, args api.SSHExecArgs) (sshserve.ExecStream, error) {
	st, closer, err := openBridgeStream(ctx, t, h, api.OpSSHExec, api.SSHExecStreamArgs{ID: sessionID, Exec: args}, link.KindExec)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(st, 64<<10)
	w := proto.NewWriter(st)
	stopFn := func() { _ = closer.Close() }
	if err := readExecStartResponse(ctx, r, stopFn, "sandbox exec"); err != nil {
		_ = closer.Close()
		return nil, err
	}
	return newRemoteExecStream(r, w, stopFn, nil), nil
}

// bridgeOpStream holds an established dedicated bridge process along with its
// buffered stdout reader, transport keep-alive period and lifetime cancel hook.
type bridgeOpStream struct {
	proc       Proc
	br         *bufio.Reader
	keepAlive  time.Duration
	cancelLife context.CancelFunc
}

// bridgeKeepAlivePolicy returns the bridge --idle-exit seconds and client
// keep-alive period for t (non-zero when t implements KeepAliver, so transports
// without EOF-on-disconnect reap abandoned bridges automatically).
func bridgeKeepAlivePolicy(t Transport) (idleExit int, keepAlive time.Duration) {
	ka, _ := t.(KeepAliver)
	if ka == nil {
		return 0, 0
	}
	return int(BridgeIdleExit.Seconds()), ka.KeepAlive()
}

// startTransportProc starts remote with a cancellable lifetime context bridged
// to setup ctx before calling t.Start. Cancelling ctx interrupts a blocked
// t.Start immediately; once setup returns cleanly, the bridge is removed and
// the caller owns cancelLife for teardown.
func startTransportProc(ctx context.Context, t Transport, remote string) (Proc, context.CancelFunc, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	lifeCtx, cancelLife := context.WithCancel(context.WithoutCancel(ctx))
	stopSetup := context.AfterFunc(ctx, cancelLife)
	proc, err := t.Start(lifeCtx, remote)
	setupStopped := !stopSetup()
	if err != nil {
		cancelLife()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	if setupStopped && ctx.Err() != nil {
		cancelLife()
		_ = proc.Stdin().Close()
		proc.Kill()
		_ = proc.Wait()
		return nil, nil, ctx.Err()
	}
	return proc, cancelLife, nil
}

// startBridgeOp opens a dedicated bridge connection on t, performs the bridge
// hello and streaming op request, and returns the live stream handle once the
// supervisor replies OK. It never installs a helper silently; a missing,
// outdated or digest-mismatched helper returns the same UserError as
// Dial(WithoutInstall).
func startBridgeOp(ctx context.Context, t Transport, h Host, op string, args any) (bridgeOpStream, error) {
	return startBridgeOpWithOptions(ctx, t, h, op, "", args, nil)
}

func startBridgeOpWithOptions(ctx context.Context, t Transport, h Host, op, requiredFeature string, args, respOut any) (bridgeOpStream, error) {
	st := storeFromContext(ctx)
	hb := st.HostBinaries()
	if !hb.Embedded() {
		hb.LoadCached(ctx, version.Version, st.CacheDir())
	}
	idleExit, keepAlive := bridgeKeepAlivePolicy(t)
	remote := bridgeCommand(st.HelperVersion(), idleExit, helperDigestsFor(st))
	proc, cancelLife, err := startTransportProc(ctx, t, remote)
	if err != nil {
		return bridgeOpStream{}, err
	}
	cancelProc := func() {
		cancelLife()
		_ = proc.Stdin().Close()
		proc.Kill()
	}
	stopCancel := context.AfterFunc(ctx, cancelProc)
	defer stopCancel()
	br := bufio.NewReaderSize(proc.Stdout(), 256<<10)
	bw := proto.NewWriter(proc.Stdin())
	abort := func() {
		stopCancel()
		cancelProc()
		_ = proc.Wait()
	}

	if err := bw.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "client",
	}); err != nil {
		stopCancel()
		cancelLife()
		return bridgeOpStream{}, streamBridgeStartError(ctx, h, proc, t.ReachHint(), fmt.Errorf("send bridge hello to %s: %w", h.Name, err))
	}
	hf, err := readFrameCtx(ctx, br, cancelProc)
	if err != nil {
		stopCancel()
		cancelLife()
		return bridgeOpStream{}, streamBridgeStartError(ctx, h, proc, t.ReachHint(), fmt.Errorf("read bridge hello from %s: %w", h.Name, err))
	}
	if hf.Type != proto.THello {
		abort()
		return bridgeOpStream{}, errors.New("unexpected first frame from host")
	}
	var hello proto.Hello
	if err := json.Unmarshal(hf.Payload, &hello); err != nil {
		abort()
		return bridgeOpStream{}, fmt.Errorf("read the host's hello: %w", err)
	}
	if err := hello.Check(version.Protocol); err != nil {
		abort()
		return bridgeOpStream{}, &UserError{Msg: CleanLine(err.Error()), Hint: brand.Name + " host upgrade " + ShellQuote(h.Name), Code: "protocol"}
	}
	if requiredFeature != "" && !slices.Contains(hello.Features, requiredFeature) {
		abort()
		return bridgeOpStream{}, &UserError{
			Msg:  "the helper on " + h.Name + " is too old for " + op,
			Hint: brand.Name + " host upgrade " + ShellQuote(h.Name),
			Code: "wall_helper_old",
		}
	}
	var rawArgs json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			abort()
			return bridgeOpStream{}, fmt.Errorf("encode %s request: %w", op, err)
		}
		rawArgs = b
	}
	if err := bw.WriteJSONCtx(ctx, proto.TRequest, proto.Request{ID: 1, Op: op, Args: rawArgs}); err != nil {
		abort()
		if ctx.Err() != nil {
			return bridgeOpStream{}, ctx.Err()
		}
		return bridgeOpStream{}, fmt.Errorf("send %s request to %s: %w", op, h.Name, err)
	}
	rf, err := readFrameCtx(ctx, br, cancelProc)
	if err != nil {
		abort()
		if ctx.Err() != nil {
			return bridgeOpStream{}, ctx.Err()
		}
		return bridgeOpStream{}, fmt.Errorf("read %s reply from %s: %w", op, h.Name, err)
	}
	if err := decodeBridgeOpResponse(h, op, rf, respOut); err != nil {
		abort()
		return bridgeOpStream{}, err
	}
	if !stopCancel() && ctx.Err() != nil {
		abort()
		return bridgeOpStream{}, ctx.Err()
	}
	return bridgeOpStream{proc: proc, br: br, keepAlive: keepAlive, cancelLife: cancelLife}, nil
}

func decodeBridgeOpResponse(h Host, op string, rf proto.Frame, respOut any) error {
	if rf.Type != proto.TResponse {
		return fmt.Errorf("unexpected response frame %#02x for %s", byte(rf.Type), op)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil {
		return fmt.Errorf("decode %s reply from %s: %w", op, h.Name, err)
	}
	if !resp.OK {
		if resp.Error != nil {
			if resp.Error.Code == "unknown_op" {
				return &UserError{
					Msg:  "the helper on " + h.Name + " is too old for walled " + op,
					Hint: brand.Name + " host upgrade " + ShellQuote(h.Name),
					Code: "wall_helper_old",
				}
			}
			return hostErrorOn(h.Name, resp.Error)
		}
		return fmt.Errorf("%s failed on %s", op, h.Name)
	}
	if respOut != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, respOut); err != nil {
			return fmt.Errorf("decode %s result: %w", op, err)
		}
	}
	return nil
}

// openBridgeStream opens a dedicated bridge connection on t, performs the
// bridge hello and streaming op request, and accepts the supervisor-opened
// internal/link stream of kind wantKind (spec 10.5).
func openBridgeStream(ctx context.Context, t Transport, h Host, op string, args any, wantKind link.Kind) (*link.Stream, io.Closer, error) {
	bs, err := startBridgeOp(ctx, t, h, op, args)
	if err != nil {
		return nil, nil, err
	}

	pconn := &procNetConn{proc: bs.proc, br: bs.br, cancelLife: bs.cancelLife}
	lnk := link.New(pconn, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
		KeepAlive:            bs.keepAlive,
	})
	st, err := lnk.Accept(ctx)
	if err != nil {
		_ = lnk.Close()
		_ = pconn.Close()
		return nil, nil, fmt.Errorf("open %s stream on %s: %w", op, h.Name, err)
	}
	if st.Kind() != wantKind {
		_ = st.Close()
		_ = lnk.Close()
		_ = pconn.Close()
		return nil, nil, fmt.Errorf("unexpected stream kind %q from %s (want %q)", st.Kind(), h.Name, wantKind)
	}
	closer := closeFunc(func() error {
		_ = st.Close()
		_ = lnk.Close()
		_ = pconn.Close()
		return nil
	})
	return st, closer, nil
}
