package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

type blockingStartTransport struct {
	started chan struct{}
	unblock chan struct{}
}

func (t *blockingStartTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}

func (t *blockingStartTransport) Start(ctx context.Context, _ string) (Proc, error) {
	select {
	case <-t.started:
	default:
		close(t.started)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.unblock:
		return nil, errors.New("unblocked")
	}
}

func (t *blockingStartTransport) ReachHint() string { return "ssh box" }

func TestStartTransportProcCancelsBlockedStartAndOutlivesSetupCtx(t *testing.T) {
	t.Parallel()
	_ = HelperVersion()

	t.Run("startBridgeOpWithOptions", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-tr.started
			cancel()
		}()
		start := time.Now()
		_, err := startBridgeOpWithOptions(ctx, tr, Host{Name: "box"}, api.OpSSHOpen, "", nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("startBridgeOpWithOptions hung for %v", time.Since(start))
		}
	})

	t.Run("startProcWithHandshakeCtx", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-tr.started
			cancel()
		}()
		_, _, err := startProcWithHandshakeCtx(ctx, tr, "echo hi")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("openSFTPOn-ordinary", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-tr.started
			cancel()
		}()
		_, _, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("dial", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-tr.started
			cancel()
		}()
		_, err := dial(ctx, Host{Name: "box"}, route{t: tr})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

type keepAliveBridgeTransport struct {
	period   time.Duration
	mu       sync.Mutex
	remotes  []string
	proc     *blockingStageProc
	lifeDone <-chan struct{}
}

func (k *keepAliveBridgeTransport) KeepAlive() time.Duration { return k.period }
func (k *keepAliveBridgeTransport) ReachHint() string        { return "ssh box" }
func (k *keepAliveBridgeTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}
func (k *keepAliveBridgeTransport) Start(ctx context.Context, remote string) (Proc, error) {
	k.mu.Lock()
	k.remotes = append(k.remotes, remote)
	k.lifeDone = ctx.Done()
	k.mu.Unlock()
	return k.proc, nil
}

func TestOpenSSHPresenceUsesKeepAliveAndIdleExit(t *testing.T) {
	t.Parallel()
	proc := newBlockingStageProc()
	tr := &keepAliveBridgeTransport{period: 20 * time.Millisecond, proc: proc}

	var pings atomic.Int32
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		br := bufio.NewReader(proc.stdinR)
		bw := proto.NewWriter(proc.stdoutW)
		if _, err := proto.Read(br); err != nil {
			return
		}
		_ = bw.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "bridge",
		})
		if _, err := proto.Read(br); err != nil {
			return
		}
		_ = bw.WriteJSON(proto.TResponse, proto.Response{ID: 1, OK: true})
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type == proto.TPing {
				pings.Add(1)
			}
		}
	}()

	setupCtx, setupCancel := context.WithTimeout(context.Background(), 2*time.Second)
	closer, err := OpenSSHPresence(setupCtx, tr, Host{Name: "box"}, "abcd2345")
	setupCancel() // stream must outlive setupCtx!
	if err != nil {
		t.Fatalf("OpenSSHPresence: %v", err)
	}
	if len(tr.remotes) != 1 || !strings.Contains(tr.remotes[0], "--idle-exit 30") {
		t.Fatalf("remotes = %q, want --idle-exit 30", tr.remotes)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && pings.Load() < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if pings.Load() < 2 {
		t.Fatalf("expected >=2 keepalive pings while ssh.open held, got %d", pings.Load())
	}
	proc.Kill() // allow Wait to finish on close
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close: %v", err)
	}
	<-srvDone
	select {
	case <-tr.lifeDone:
	default:
		t.Fatal("expected proc lifetime context to cancel on Close")
	}
}

type hookedPingStdin struct {
	io.WriteCloser
	onPingStart func()
	onPingEnd   func()
	once        sync.Once
}

func (h *hookedPingStdin) Write(p []byte) (int, error) {
	if len(p) == 5 && p[4] == byte(proto.TPing) {
		var end func()
		h.once.Do(func() {
			if h.onPingStart != nil {
				h.onPingStart()
			}
			end = h.onPingEnd
		})
		if end != nil {
			defer end()
		}
	}
	return h.WriteCloser.Write(p)
}

type customStdinProc struct {
	*blockingStageProc
	stdin io.WriteCloser
}

func (p *customStdinProc) Stdin() io.WriteCloser { return p.stdin }

type killOnlyWriteCloser struct {
	entered chan struct{}
	unblock <-chan struct{}
	once    sync.Once
}

func (w *killOnlyWriteCloser) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.unblock
	return 0, io.ErrClosedPipe
}

func (w *killOnlyWriteCloser) Close() error { return nil }

func TestOpenSSHPresenceCloseDoesNotDeadlockOnStalledKeepAliveWrite(t *testing.T) {
	t.Parallel()

	t.Run("stalled pipe unblocked by stdin close and kill fallback", func(t *testing.T) {
		t.Parallel()
		base := newBlockingStageProc()
		pingEntered := make(chan struct{})
		pingExited := make(chan struct{})
		proc := &customStdinProc{
			blockingStageProc: base,
			stdin: &hookedPingStdin{
				WriteCloser: base.stdinW,
				onPingStart: func() { close(pingEntered) },
				onPingEnd:   func() { close(pingExited) },
			},
		}
		tr := &keepAliveBridgeTransport{period: 10 * time.Millisecond, proc: base}
		// Override Start to return the hooked proc while keeping keepAliveBridgeTransport's KeepAlive/lifeDone.
		trWrap := &hookedKeepAliveTransport{keepAliveBridgeTransport: tr, hooked: proc}

		srvReady := make(chan struct{})
		go func() {
			br := bufio.NewReader(base.stdinR)
			bw := proto.NewWriter(base.stdoutW)
			if _, err := proto.Read(br); err != nil {
				return
			}
			_ = bw.WriteJSON(proto.THello, proto.Hello{
				Magic:    proto.Magic,
				Protocol: version.Protocol,
				Version:  version.Version,
				Role:     "bridge",
			})
			if _, err := proto.Read(br); err != nil {
				return
			}
			_ = bw.WriteJSON(proto.TResponse, proto.Response{ID: 1, OK: true})
			close(srvReady)
			// Intentionally stop reading base.stdinR so the keepalive ping blocks in Write.
		}()

		closer, err := OpenSSHPresence(context.Background(), trWrap, Host{Name: "box"}, "abcd2345")
		if err != nil {
			t.Fatalf("OpenSSHPresence: %v", err)
		}
		<-srvReady
		select {
		case <-pingEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for keepalive goroutine to enter blocked Write")
		}

		// Close must NOT hang even without calling proc.Kill() first.
		closedCh := make(chan error, 1)
		go func() { closedCh <- closer.Close() }()

		select {
		case <-pingExited:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Close did not unblock stalled keepalive Write via stdin close")
		}
		select {
		case err := <-closedCh:
			if err != nil {
				t.Fatalf("closer.Close: %v", err)
			}
		case <-time.After(5 * time.Second):
			base.Kill()
			t.Fatal("OpenSSHPresence Close deadlocked on stalled keepalive write")
		}
		if !base.killed.Load() || !base.waited.Load() {
			t.Fatalf("expected Kill fallback and Wait after stalled bridge: killed=%v waited=%v", base.killed.Load(), base.waited.Load())
		}
		select {
		case <-tr.lifeDone:
		default:
			t.Fatal("expected proc lifetime context to cancel on Close")
		}
	})

	t.Run("kill fallback unblocks write that ignores stdin Close", func(t *testing.T) {
		t.Parallel()
		base := newBlockingStageProc()
		kw := &killOnlyWriteCloser{entered: make(chan struct{}), unblock: base.done}
		proc := &customStdinProc{blockingStageProc: base, stdin: kw}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = proc.Wait()
		}()
		kaDone := make(chan struct{})
		go func() {
			defer close(kaDone)
			_, _ = proc.Stdin().Write([]byte{1, 0, 0, 0, byte(proto.TPing)})
		}()
		<-kw.entered

		start := time.Now()
		closePresenceBridge(proc, nil, nil, done, kaDone, 40*time.Millisecond)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("closePresenceBridge hung for %s", elapsed)
		}
		if !base.killed.Load() || !base.waited.Load() {
			t.Fatalf("expected Kill and Wait: killed=%v waited=%v", base.killed.Load(), base.waited.Load())
		}
	})
}

type hookedKeepAliveTransport struct {
	*keepAliveBridgeTransport
	hooked Proc
}

func (h *hookedKeepAliveTransport) Start(ctx context.Context, remote string) (Proc, error) {
	if _, err := h.keepAliveBridgeTransport.Start(ctx, remote); err != nil {
		return nil, err
	}
	return h.hooked, nil
}

func TestOpenSFTPOrdinaryCloserKillsHungProcess(t *testing.T) {
	oldWait := sftpCloseWait
	sftpCloseWait = 40 * time.Millisecond
	t.Cleanup(func() { sftpCloseWait = oldWait })

	proc := newBlockingStageProc()
	tr := &blockingStageTransport{proc: proc}
	go func() {
		var hdr [4]byte
		if _, err := io.ReadFull(proc.stdinR, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if _, err := io.CopyN(io.Discard, proc.stdinR, int64(n)); err != nil {
			return
		}
		_, _ = proc.stdoutW.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3})
		_, _ = io.Copy(io.Discard, proc.stdinR)
	}()

	_, closer, err := openSFTPOn(context.Background(), tr, Host{Name: "box"}, "abcd2345", false)
	if err != nil {
		t.Fatalf("openSFTPOn: %v", err)
	}
	start := time.Now()
	_ = closer.Close()
	if time.Since(start) > time.Second {
		t.Fatalf("ordinary SFTP closer hung for %v", time.Since(start))
	}
	if !proc.killed.Load() || !proc.waited.Load() {
		t.Fatalf("ordinary SFTP closer did not kill and wait hung proc: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
	}
}

type failingStderrProc struct {
	stderr string
	stdinW *io.PipeWriter
	outR   *io.PipeReader
}

func (f *failingStderrProc) Stdin() io.WriteCloser { return f.stdinW }
func (f *failingStderrProc) Stdout() io.Reader     { return f.outR }
func (f *failingStderrProc) Stderr() string        { return f.stderr }
func (f *failingStderrProc) Kill()                 {}
func (f *failingStderrProc) Wait() error           { return errors.New("exit status 255") }

type staticProcTransport struct{ proc Proc }

func (s staticProcTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}
func (s staticProcTransport) Start(context.Context, string) (Proc, error) { return s.proc, nil }
func (s staticProcTransport) ReachHint() string                           { return "ssh box" }

func TestOpenSFTPOnSurfacesHostKeyChanged(t *testing.T) {
	t.Parallel()
	for _, stage := range []bool{false, true} {
		name := "ordinary"
		if stage {
			name = "stage"
		}
		t.Run(name, func(t *testing.T) {
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			_ = inR.Close()
			_ = outW.Close()
			proc := &failingStderrProc{
				stdinW: inW,
				outR:   outR,
				stderr: "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
					"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
					"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
					"Offending ED25519 key in /tmp/known_hosts:1\n" +
					"Host key verification failed.\n",
			}
			st := NewStore(Roots{ConfigDir: t.TempDir(), CacheDir: t.TempDir(), StateDir: t.TempDir()})
			pinPath, err := st.PinPath("box")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pinPath, []byte(HostKeyAlias("box")+" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := WithStore(context.Background(), st)
			_, _, err = openSFTPOn(ctx, staticProcTransport{proc: proc}, Host{Name: "box", SSH: "me@example.invalid"}, "abcd2345", stage)
			var ue *UserError
			if !errors.As(err, &ue) {
				t.Fatalf("openSFTPOn err = %v, want *UserError", err)
			}
			if ue.Code != "host_key_changed" || ue.Kind != KindRefused {
				t.Fatalf("UserError = {Code:%q Kind:%v Msg:%q Hint:%q}, want host_key_changed/KindRefused", ue.Code, ue.Kind, ue.Msg, ue.Hint)
			}
		})
	}
}
