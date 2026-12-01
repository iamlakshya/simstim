package sshserve

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestServeHandshakeCancelAndTimeout(t *testing.T) {
	key, err := EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("cancel during stalled handshake", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer cliConn.Close()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Serve(ctx, srvConn, key, &fakeBackend{})
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Serve = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Serve blocked in stalled handshake after ctx cancel")
		}
	})

	t.Run("timeout during stalled handshake", func(t *testing.T) {
		old := handshakeTimeout
		handshakeTimeout = 50 * time.Millisecond
		t.Cleanup(func() { handshakeTimeout = old })

		srvConn, cliConn := net.Pipe()
		defer cliConn.Close()
		done := make(chan error, 1)
		go func() {
			done <- Serve(context.Background(), srvConn, key, &fakeBackend{})
		}()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Serve = %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Serve ignored handshake timeout")
		}
	})
}

func TestServeStdioCancelUnblocksBlockedRead(t *testing.T) {
	key, err := EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("pre-handshake with peer holding stdin open", func(t *testing.T) {
		c2sR, c2sW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer c2sW.Close()
		s2cR, s2cW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer s2cR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeStdio(ctx, c2sR, s2cW, key, &fakeBackend{})
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("ServeStdio = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			_ = c2sR.Close()
			t.Fatal("ServeStdio stayed blocked on stdin read after cancel")
		}
	})

	t.Run("post-handshake with peer holding stdin open", func(t *testing.T) {
		c2sR, c2sW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer c2sW.Close()
		s2cR, s2cW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer s2cR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeStdio(ctx, c2sR, s2cW, key, &fakeBackend{})
		}()

		cliConn := &stdioConn{r: s2cR, w: c2sW}
		cconn, chans, reqs, err := ssh.NewClientConn(cliConn, "s.h."+brand.Name, &ssh.ClientConfig{
			User:            "agent",
			HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
		})
		if err != nil {
			t.Fatalf("NewClientConn: %v", err)
		}
		cli := ssh.NewClient(cconn, chans, reqs)
		defer cli.Close()
		// Wait until the server is past handshake and actively serving requests.
		if _, _, err := cli.SendRequest("ping@test", true, nil); err != nil {
			t.Fatalf("SendRequest(ping): %v", err)
		}

		// Cancel without closing c2sW or c2sR from the test.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeStdio post-handshake cancel = %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			_ = c2sR.Close()
			t.Fatal("ServeStdio hung post-handshake after cancel")
		}
	})
}

type blockingExec struct {
	inR, outR, errR *io.PipeReader
	inW, outW, errW *io.PipeWriter
	closed          atomic.Bool
	waitCode        int
	waitErr         error
	resizeErr       error
	signalErr       error
	mu              sync.Mutex
	resized         [][2]int
	done            chan struct{}
	closeOnce       sync.Once
}

func newBlockingExec(waitCode int, waitErr error) *blockingExec {
	ir, iw := io.Pipe()
	or, ow := io.Pipe()
	er, ew := io.Pipe()
	return &blockingExec{
		inR: ir, inW: iw, outR: or, outW: ow, errR: er, errW: ew,
		waitCode: waitCode, waitErr: waitErr, done: make(chan struct{}),
	}
}

func (e *blockingExec) Stdin() io.WriteCloser { return e.inW }
func (e *blockingExec) Stdout() io.Reader     { return e.outR }
func (e *blockingExec) Stderr() io.Reader     { return e.errR }
func (e *blockingExec) Resize(c, r int) error {
	e.mu.Lock()
	e.resized = append(e.resized, [2]int{c, r})
	e.mu.Unlock()
	return e.resizeErr
}
func (e *blockingExec) Signal(string) error { return e.signalErr }
func (e *blockingExec) Wait() (int, error) {
	<-e.done
	return e.waitCode, e.waitErr
}
func (e *blockingExec) Close() error {
	e.closed.Store(true)
	e.closeOnce.Do(func() {
		_ = e.inR.Close()
		_ = e.inW.Close()
		_ = e.outW.Close()
		_ = e.errW.Close()
		close(e.done)
	})
	return nil
}

type lifecycleBackend struct {
	onExec func(api.SSHExecArgs) (ExecStream, error)
	onSFTP func() (io.ReadWriteCloser, error)
	onDial func() (io.ReadWriteCloser, error)
}

func (b *lifecycleBackend) StartExec(_ context.Context, args api.SSHExecArgs) (ExecStream, error) {
	return b.onExec(args)
}
func (b *lifecycleBackend) OpenSFTP(_ context.Context) (io.ReadWriteCloser, error) {
	return b.onSFTP()
}
func (b *lifecycleBackend) DialPort(_ context.Context, _ string, _ uint32) (io.ReadWriteCloser, error) {
	return b.onDial()
}

func startTestSSHServer(t *testing.T, backend Backend) (cli *ssh.Client, cancel context.CancelFunc, srvDone <-chan error) {
	t.Helper()
	key, err := EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			done <- aerr
			return
		}
		done <- Serve(ctx, c, key, backend)
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cconn, chans, reqs, err := ssh.NewClientConn(cc, "s.h."+brand.Name, &ssh.ClientConfig{
		User:            "agent",
		HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
	})
	if err != nil {
		_ = cc.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	cli = ssh.NewClient(cconn, chans, reqs)
	t.Cleanup(func() { _ = cli.Close() })
	return cli, cancel, done
}

func TestServeClosesIdleExecBackendOnDisconnect(t *testing.T) {
	be := newBlockingExec(0, nil)
	started := make(chan struct{})
	cli, cancel, srvDone := startTestSSHServer(t, &lifecycleBackend{
		onExec: func(api.SSHExecArgs) (ExecStream, error) {
			close(started)
			return be, nil
		},
	})
	sess, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("sleep 60"); err != nil {
		t.Fatal(err)
	}
	<-started
	_ = sess.Close()
	_ = cli.Close()
	cancel()

	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Serve = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		_ = be.Close()
		t.Fatal("Serve hung waiting for idle ExecStream instead of closing backend")
	}
	if !be.closed.Load() {
		t.Fatal("ExecStream.Close was not called on disconnect")
	}
}

func TestSpliceStreamsUnblocksWhenRemoteClosesFirst(t *testing.T) {
	cli, cancel, srvDone := startTestSSHServer(t, &lifecycleBackend{
		onSFTP: func() (io.ReadWriteCloser, error) {
			// Remote immediately closes its output without waiting for client EOF.
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			_ = s2cW.Close()
			_ = c2sR.Close()
			return pipeRWC{r: s2cR, w: c2sW}, nil
		},
		onDial: func() (io.ReadWriteCloser, error) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			go func() {
				_, _ = s2cW.Write([]byte("done"))
				_ = s2cW.Close()
				_ = c2sR.Close()
			}()
			return pipeRWC{r: s2cR, w: c2sW}, nil
		},
	})

	// 1. direct-tcpip where remote writes and closes while client never closes write side.
	tc, err := cli.Dial("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	got, err := io.ReadAll(tc)
	if err != nil || string(got) != "done" {
		t.Fatalf("direct-tcpip read = %q, %v", got, err)
	}

	// 2. SFTP subsystem where remote closes first: must send exit-status and close
	// even while the client leaves its write side open.
	ch, reqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel(session): %v", err)
	}
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
	if err != nil || !ok {
		t.Fatalf("SendRequest(subsystem sftp) = (%v, %v)", ok, err)
	}
	gotExitStatus := make(chan bool, 1)
	go func() {
		for req := range reqs {
			if req.Type == "exit-status" && len(req.Payload) == 4 {
				gotExitStatus <- true
				return
			}
		}
		gotExitStatus <- false
	}()
	select {
	case ok := <-gotExitStatus:
		if !ok {
			t.Fatal("SFTP channel closed without sending exit-status")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SFTP session hung waiting for exit-status after remote EOF")
	}

	_ = tc.Close()
	_ = ch.Close()
	_ = cli.Close()
	cancel()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve leaked goroutines after remote-first EOF")
	}
}

func TestPumpExecWaitErrorAndSignalResizeErrorsAndDimClamp(t *testing.T) {
	var gotArgs api.SSHExecArgs
	var be *blockingExec
	cli, cancel, srvDone := startTestSSHServer(t, &lifecycleBackend{
		onExec: func(args api.SSHExecArgs) (ExecStream, error) {
			gotArgs = args
			if args.Command == "wait-err" {
				ex := newBlockingExec(0, errors.New("wait failed"))
				_ = ex.Close()
				return ex, nil
			}
			if args.Command == "neg-exit" {
				ex := newBlockingExec(-1, nil)
				_ = ex.Close()
				return ex, nil
			}
			be = newBlockingExec(0, nil)
			be.resizeErr = errors.New("resize unsupported")
			be.signalErr = errors.New("signal unsupported")
			return be, nil
		},
	})

	// 1. Wait() error with code 0 must report non-zero exit status (255), never 0.
	sess1, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	err = sess1.Run("wait-err")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 {
		t.Fatalf("wait-err Run = %v, want non-zero ExitError", err)
	}
	_ = sess1.Close()

	// 2. Negative exit code must report non-zero exit status (255), not wrapped uint32.
	sess2, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	err = sess2.Run("neg-exit")
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 255 {
		t.Fatalf("neg-exit Run = %v, want exit 255", err)
	}
	_ = sess2.Close()

	// 3. Oversized PTY dims clamped; Resize/Signal errors reply false.
	sess3, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess3.RequestPty("xterm", 999999, 888888, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess3.Start("live"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if gotArgs.Cols != maxTermDim || gotArgs.Rows != maxTermDim {
		t.Errorf("PTY dims = (%d, %d), want clamped (%d, %d)", gotArgs.Cols, gotArgs.Rows, maxTermDim, maxTermDim)
	}
	ok, err := sess3.SendRequest("window-change", true, ssh.Marshal(struct {
		Cols, Rows, Width, Height uint32
	}{123456, 654321, 0, 0}))
	if err != nil || ok {
		t.Errorf("window-change with backend error = (%v, %v), want (false, nil)", ok, err)
	}
	ok, err = sess3.SendRequest("signal", true, ssh.Marshal(struct{ Name string }{"TERM"}))
	if err != nil || ok {
		t.Errorf("signal with backend error = (%v, %v), want (false, nil)", ok, err)
	}
	be.mu.Lock()
	resized := append([][2]int(nil), be.resized...)
	be.mu.Unlock()
	if len(resized) != 1 || resized[0] != [2]int{maxTermDim, maxTermDim} {
		t.Errorf("resized = %v, want [[%d %d]]", resized, maxTermDim, maxTermDim)
	}

	_ = be.Close()
	_ = sess3.Wait()
	_ = sess3.Close()
	_ = cli.Close()
	cancel()
	<-srvDone
}

func TestServeConcurrentChannelLimit(t *testing.T) {
	old := maxConcurrentChannels
	maxConcurrentChannels = 3
	t.Cleanup(func() { maxConcurrentChannels = old })

	cli, cancel, srvDone := startTestSSHServer(t, &fakeBackend{})
	var open []ssh.Channel
	for range 3 {
		ch, reqs, err := cli.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("OpenChannel within limit: %v", err)
		}
		go ssh.DiscardRequests(reqs)
		open = append(open, ch)
	}
	// 4th simultaneous channel must be rejected with ResourceShortage.
	if ch, _, err := cli.OpenChannel("session", nil); err == nil {
		_ = ch.Close()
		t.Fatal("4th concurrent channel succeeded, want ResourceShortage")
	} else {
		var oce *ssh.OpenChannelError
		if !errors.As(err, &oce) || oce.Reason != ssh.ResourceShortage {
			t.Fatalf("4th channel err = %#v, want ssh.ResourceShortage", err)
		}
	}
	for _, ch := range open {
		_ = ch.Close()
	}
	_ = cli.Close()
	cancel()
	<-srvDone
}

type trackCloseRWC struct {
	r         *io.PipeReader
	w         *io.PipeWriter
	closeOnce sync.Once
	closed    chan struct{}
}

func newTrackCloseRWC() *trackCloseRWC {
	r, _ := io.Pipe()
	_, w := io.Pipe()
	return &trackCloseRWC{r: r, w: w, closed: make(chan struct{})}
}

func (c *trackCloseRWC) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *trackCloseRWC) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *trackCloseRWC) CloseWrite() error           { return c.w.Close() }
func (c *trackCloseRWC) Close() error {
	c.closeOnce.Do(func() {
		_ = c.r.Close()
		_ = c.w.Close()
		close(c.closed)
	})
	return nil
}

func TestHandleDirectTCPIPClientCloseReleasesSlotAndRemote(t *testing.T) {
	old := maxConcurrentChannels
	maxConcurrentChannels = 1
	t.Cleanup(func() { maxConcurrentChannels = old })

	var firstRemote *trackCloseRWC
	var dialCount atomic.Int32
	cli, cancel, srvDone := startTestSSHServer(t, &lifecycleBackend{
		onDial: func() (io.ReadWriteCloser, error) {
			n := dialCount.Add(1)
			if n == 1 {
				// Silent remote peer that never writes or closes on its own.
				firstRemote = newTrackCloseRWC()
				return firstRemote, nil
			}
			// Second dial verifies TCP half-close still works: waits for client EOF, then replies.
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			go func() {
				_, _ = io.ReadAll(c2sR)
				_, _ = s2cW.Write([]byte("after-eof"))
				_ = s2cW.Close()
			}()
			return &halfClosePipeRWC{r: s2cR, w: c2sW}, nil
		},
	})

	tc1, err := cli.Dial("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("first Dial: %v", err)
	}
	if err := tc1.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	select {
	case <-firstRemote.closed:
	case <-time.After(2 * time.Second):
		_ = firstRemote.Close()
		t.Fatal("handleDirectTCPIP leaked silent remote stream after client channel close")
	}

	// Single concurrency slot must be free immediately; test half-close over a direct-tcpip channel.
	payload := ssh.Marshal(struct {
		DestAddr   string
		DestPort   uint32
		OriginAddr string
		OriginPort uint32
	}{"127.0.0.1", 8080, "127.0.0.1", 12345})
	var ch ssh.Channel
	var reqs <-chan *ssh.Request
	deadline := time.Now().Add(2 * time.Second)
	for {
		ch, reqs, err = cli.OpenChannel("direct-tcpip", payload)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second OpenChannel(direct-tcpip) never recovered slot: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	go ssh.DiscardRequests(reqs)
	if err := ch.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(ch)
	if err != nil || string(got) != "after-eof" {
		t.Fatalf("half-close read = (%q, %v), want (%q, nil)", got, err, "after-eof")
	}
	_ = ch.Close()

	_ = cli.Close()
	cancel()
	<-srvDone
}

type halfClosePipeRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *halfClosePipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *halfClosePipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *halfClosePipeRWC) CloseWrite() error           { return p.w.Close() }
func (p *halfClosePipeRWC) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}
