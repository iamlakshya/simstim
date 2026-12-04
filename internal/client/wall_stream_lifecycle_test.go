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

	t.Run("startBridgeOpWithOptions", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := startBridgeOpWithOptions(ctx, tr, Host{Name: "box"}, api.OpSSHOpen, "", nil, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("startBridgeOpWithOptions hung for %v", time.Since(start))
		}
	})

	t.Run("startProcWithHandshakeCtx", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, _, err := startProcWithHandshakeCtx(ctx, tr, "echo hi")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("openSFTPOn-ordinary", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, _, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("dial", func(t *testing.T) {
		tr := &blockingStartTransport{started: make(chan struct{}), unblock: make(chan struct{})}
		defer close(tr.unblock)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, err := dial(ctx, Host{Name: "box"}, route{t: tr})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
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
