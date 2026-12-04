package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockingStageProc struct {
	stdinR  *io.PipeReader
	stdinW  *io.PipeWriter
	stdoutR *io.PipeReader
	stdoutW *io.PipeWriter
	killed  atomic.Bool
	waited  atomic.Bool
	done    chan struct{}
	once    sync.Once
}

func newBlockingStageProc() *blockingStageProc {
	sr, sw := io.Pipe()
	or, ow := io.Pipe()
	return &blockingStageProc{
		stdinR:  sr,
		stdinW:  sw,
		stdoutR: or,
		stdoutW: ow,
		done:    make(chan struct{}),
	}
}

func (p *blockingStageProc) Stdin() io.WriteCloser { return p.stdinW }
func (p *blockingStageProc) Stdout() io.Reader     { return p.stdoutR }
func (p *blockingStageProc) Stderr() string        { return "" }
func (p *blockingStageProc) Wait() error {
	<-p.done
	p.waited.Store(true)
	return nil
}

func (p *blockingStageProc) Kill() {
	p.once.Do(func() {
		p.killed.Store(true)
		_ = p.stdinR.Close()
		_ = p.stdinW.Close()
		_ = p.stdoutW.Close()
		close(p.done)
	})
}

type blockingStageTransport struct {
	proc       *blockingStageProc
	gotCtx     context.Context
	gotCommand string
	started    chan struct{}
	startOnce  sync.Once
}

func (b *blockingStageTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unexpected Run")
}

func (b *blockingStageTransport) Start(ctx context.Context, remote string) (Proc, error) {
	b.gotCtx = ctx
	b.gotCommand = remote
	if b.started != nil {
		b.startOnce.Do(func() { close(b.started) })
	}
	return b.proc, nil
}

func (b *blockingStageTransport) ReachHint() string { return "check host" }

func TestOpenStageSFTPCancelsHandshakeAndReapsProc(t *testing.T) {
	t.Parallel()
	_ = HelperVersion()
	proc := newBlockingStageProc()
	tr := &blockingStageTransport{proc: proc}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		var one [1]byte
		_, _ = proc.stdinR.Read(one[:])
		cancel()
	}()

	start := time.Now()
	_, _, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("openSFTPOn err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("openSFTPOn took too long to cancel: %v", time.Since(start))
	}
	if tr.gotCtx == nil || tr.gotCtx.Err() == nil {
		t.Fatalf("stage Start did not receive cancellable ctx: %v", tr.gotCtx)
	}
	if !proc.killed.Load() || !proc.waited.Load() {
		t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
	}
}

func TestOpenStageSFTPCancelsPostHandshakeTransferAndClose(t *testing.T) {
	t.Parallel()
	proc := newBlockingStageProc()
	tr := &blockingStageTransport{proc: proc}

	// Simulate an SFTP server that finishes the SSH_FXP_INIT/VERSION handshake
	// and then stalls forever on subsequent requests.
	go func() {
		// Drain the client's SSH_FXP_INIT packet (length + type + version).
		var hdr [4]byte
		if _, err := io.ReadFull(proc.stdinR, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if _, err := io.CopyN(io.Discard, proc.stdinR, int64(n)); err != nil {
			return
		}
		// Reply with SSH_FXP_VERSION (type 2, version 3): length=5, type=2, version=3.
		resp := []byte{0, 0, 0, 5, 2, 0, 0, 0, 3}
		_, _ = proc.stdoutW.Write(resp)
		// Stall forever reading stdin until killed.
		_, _ = io.Copy(io.Discard, proc.stdinR)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sc, closer, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", true)
	if err != nil {
		t.Fatalf("openSFTPOn handshake: %v", err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, statErr := sc.Stat("/never-answers")
	if statErr == nil {
		t.Fatal("expected Stat to fail when staging context expires")
	}
	_ = closer.Close()
	if time.Since(start) > 2*time.Second {
		t.Fatalf("post-handshake cancel/close hung for %v", time.Since(start))
	}
	if !proc.killed.Load() || !proc.waited.Load() {
		t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
	}
}

func TestOpenSessionSFTPCloseTerminatesStalledServer(t *testing.T) {
	t.Parallel()
	proc := newBlockingStageProc()
	tr := &blockingStageTransport{proc: proc}

	// Simulate an SFTP server that completes handshake then stalls forever
	// even after stdin closes (e.g. hung SSH network transport).
	go func() {
		var hdr [4]byte
		if _, err := io.ReadFull(proc.stdinR, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if _, err := io.CopyN(io.Discard, proc.stdinR, int64(n)); err != nil {
			return
		}
		resp := []byte{0, 0, 0, 5, 2, 0, 0, 0, 3}
		_, _ = proc.stdoutW.Write(resp)
		<-proc.done
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sc, closer, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", false)
	if err != nil {
		t.Fatalf("openSFTPOn handshake: %v", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = closer.Close() })
	defer stop()

	done := make(chan error, 1)
	go func() {
		_, serr := sc.Stat("/stalled")
		done <- serr
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case serr := <-done:
		if serr == nil {
			t.Fatal("expected Stat to fail when context cancelled")
		}
	case <-time.After(2 * time.Second):
		proc.Kill()
		t.Fatal("Stat stayed blocked for 2s after context cancellation and closer.Close()")
	}
	_ = closer.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("post-cancel close took too long: %v", elapsed)
	}
	if !proc.killed.Load() || !proc.waited.Load() {
		t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
	}
}

func TestStoreIsolatedTrustAndCopyIn(t *testing.T) {
	t.Parallel()
	dirA := t.TempDir()
	dirB := t.TempDir()
	storeA := NewStore(Roots{StateDir: dirA})
	storeB := NewStore(Roots{StateDir: dirB})

	if _, err := storeA.RememberSetupContext(context.Background(), "box", "/repo/a", true, "hash-a"); err != nil {
		t.Fatalf("storeA.RememberSetupContext: %v", err)
	}
	if got := storeB.LoadSetupAnswers("box"); len(got.Hashes) != 0 {
		t.Fatalf("storeB leaked setup answers from storeA: %+v", got)
	}
	if got := storeA.LoadSetupAnswers("box"); got.Hashes["/repo/a"] != "hash-a" {
		t.Fatalf("storeA.LoadSetupAnswers = %+v, want hash-a", got)
	}

	if _, err := storeA.RememberGrantsContext(context.Background(), "box", "/repo/a", "ghash-a", map[string]bool{"api.example.com": true}); err != nil {
		t.Fatalf("storeA.RememberGrantsContext: %v", err)
	}
	if got := storeB.LoadGrantAnswers("box"); len(got.Records) != 0 {
		t.Fatalf("storeB leaked grant answers from storeA: %+v", got)
	}
	if got := storeA.LoadGrantAnswers("box"); got.Records["/repo/a"].Hash != "ghash-a" {
		t.Fatalf("storeA.LoadGrantAnswers = %+v, want ghash-a", got)
	}

	if err := storeA.RememberCopyIn("box", "abcd2345", []string{"/tmp/a:~/a"}); err != nil {
		t.Fatalf("storeA.RememberCopyIn: %v", err)
	}
	if got, err := storeB.SavedCopyIn("box", "abcd2345"); err != nil || len(got) != 0 {
		t.Fatalf("storeB leaked copy-in specs from storeA: (%+v, %v)", got, err)
	}
	if got, err := storeA.SavedCopyIn("box", "abcd2345"); err != nil || len(got) != 1 || got[0] != "/tmp/a:~/a" {
		t.Fatalf("storeA.SavedCopyIn = (%+v, %v), want [/tmp/a:~/a]", got, err)
	}
}

type commandProcTransport struct {
	mode string
}

func (c *commandProcTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unexpected Run")
}

func (c *commandProcTransport) Start(ctx context.Context, _ string) (Proc, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSFTPSubprocessHelper$")
	cmd.Env = append(os.Environ(), "GO_TEST_SFTP_SUBPROC="+c.mode)
	return CommandProc(cmd, nil)
}

func (c *commandProcTransport) ReachHint() string { return "check host" }

// TestSFTPSubprocessHelper acts as a real child process behind CommandProc for
// TestOpenSFTPCommandProcCleanAndStalledClose. It is a no-op during normal test runs.
func TestSFTPSubprocessHelper(t *testing.T) {
	mode := os.Getenv("GO_TEST_SFTP_SUBPROC")
	if mode == "" {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(os.Stdin, hdr[:]); err != nil {
		os.Exit(2)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if _, err := io.CopyN(io.Discard, os.Stdin, int64(n)); err != nil {
		os.Exit(2)
	}
	// SSH_FXP_VERSION (type 2, version 3).
	if _, err := os.Stdout.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3}); err != nil {
		os.Exit(2)
	}
	switch mode {
	case "clean":
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "stall":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	default:
		os.Exit(3)
	}
}

func TestOpenSFTPCommandProcCleanAndStalledClose(t *testing.T) {
	for _, stage := range []bool{false, true} {
		t.Run(fmt.Sprintf("clean_stage_%v", stage), func(t *testing.T) {
			tr := &commandProcTransport{mode: "clean"}
			for range 3 {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, closer, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", stage)
				if err != nil {
					cancel()
					t.Fatalf("openSFTPOn(stage=%v): %v", stage, err)
				}
				start := time.Now()
				if err := closer.Close(); err != nil {
					cancel()
					t.Fatalf("closer.Close(stage=%v) = %v, want nil", stage, err)
				}
				if stage && time.Since(start) > 3*time.Second {
					cancel()
					t.Fatalf("clean stage close hit grace timeout: %v", time.Since(start))
				}
				cancel()
			}
		})
	}

	t.Run("stalled_stage_cancel_kills_and_reaps", func(t *testing.T) {
		tr := &commandProcTransport{mode: "stall"}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_, closer, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", true)
		if err != nil {
			t.Fatalf("openSFTPOn(stage=true): %v", err)
		}
		start := time.Now()
		cancel()
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close(stalled stage) = %v, want nil", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("stalled stage close took %v, want <3s", elapsed)
		}
	})

	t.Run("stalled_session_grace_kills_and_reaps", func(t *testing.T) {
		tr := &commandProcTransport{mode: "stall"}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, closer, err := openSFTPOn(ctx, tr, Host{Name: "box"}, "abcd2345", false)
		if err != nil {
			t.Fatalf("openSFTPOn(stage=false): %v", err)
		}
		start := time.Now()
		if err := closer.Close(); err != nil {
			t.Fatalf("closer.Close(stalled session) = %v, want nil", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("stalled session close took %v, want <3s", elapsed)
		}
	})
}
