package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestRunSSHExecSignalWorksPastInputBufferCap(t *testing.T) {
	work := t.TempDir()
	const id = "execovfa"
	saveTestManifest(t, id, work)

	for _, usePTY := range []bool{false, true} {
		mode := "pipe"
		if usePTY {
			mode = "pty"
		}
		t.Run(mode, func(t *testing.T) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			errCh := make(chan error, 1)
			go func() {
				defer c2sR.Close()
				defer s2cW.Close()
				errCh <- RunSSHExec(id, c2sR, s2cW)
			}()

			w := proto.NewWriter(c2sW)
			r := bufio.NewReader(s2cR)
			argsBytes, _ := json.Marshal(api.SSHExecArgs{
				Command: "sleep 30",
				PTY:     usePTY,
				Cols:    80,
				Rows:    24,
			})
			if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
				t.Fatal(err)
			}
			f, err := proto.Read(r)
			if err != nil || f.Type != proto.TResponse {
				t.Fatalf("first frame = %v, %v", f.Type, err)
			}

			// Flood 5 MiB (160 * 32 KiB > execInputMaxBytes = 4 MiB) of stdin
			// to a non-reading command, followed immediately by SIGKILL.
			chunk := bytes.Repeat([]byte("x"), 32<<10)
			sendDone := make(chan error, 1)
			go func() {
				for range 160 {
					if err := w.Write(proto.TInput, chunk); err != nil {
						sendDone <- err
						return
					}
				}
				sendDone <- w.WriteJSON(proto.TEvent, api.SSHSignalEvent{Signal: "KILL"})
			}()

			endedCh := make(chan proto.Ended, 1)
			readErrCh := make(chan error, 1)
			go func() {
				for {
					fr, rerr := proto.Read(r)
					if rerr != nil {
						readErrCh <- rerr
						return
					}
					if fr.Type == proto.TEnded {
						var ed proto.Ended
						_ = json.Unmarshal(fr.Payload, &ed)
						endedCh <- ed
						return
					}
				}
			}()

			start := time.Now()
			select {
			case ed := <-endedCh:
				if ed.ExitCode == 0 {
					t.Fatalf("expected non-zero exit after SIGKILL, got %+v", ed)
				}
				if time.Since(start) > 5*time.Second {
					t.Fatalf("SIGKILL after >4 MiB flood took too long: %v", time.Since(start))
				}
			case rerr := <-readErrCh:
				t.Fatalf("read frame: %v", rerr)
			case <-time.After(5 * time.Second):
				_ = c2sW.Close()
				t.Fatal("ssh-exec stalled after exceeding 4 MiB input buffer and ignored SIGKILL")
			}

			_ = c2sW.Close()
			<-sendDone
			select {
			case err := <-errCh:
				var pe *proto.Error
				if !errors.As(err, &pe) || pe.Code != "input_overflow" {
					t.Fatalf("RunSSHExec(%s) err = %#v, want input_overflow", mode, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("RunSSHExec(%s) did not return after TEnded", mode)
			}
		})
	}
}

func TestServeSSHExecPipeExitsDespiteBackgroundDescendantHoldingStdout(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "sleep 5 & echo done")
	var reaped atomic.Bool
	errCh := make(chan error, 1)
	go func() {
		defer c2sR.Close()
		defer s2cW.Close()
		errCh <- ServeSSHExecCmd(cmd, cancel, 1, api.SSHExecArgs{Command: "bg"}, c2sR, bufio.NewReader(c2sR), proto.NewWriter(s2cW), ExecHooks{
			Reaped: func(int) { reaped.Store(true) },
		})
	}()

	r := bufio.NewReader(s2cR)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TResponse {
		t.Fatalf("first frame = %v, %v", f.Type, err)
	}

	var gotOut bytes.Buffer
	endedCh := make(chan proto.Ended, 1)
	go func() {
		for {
			fr, rerr := proto.Read(r)
			if rerr != nil {
				return
			}
			switch fr.Type {
			case proto.TOutput:
				if len(fr.Payload) > 1 && fr.Payload[0] == SSHStreamStdout {
					gotOut.Write(fr.Payload[1:])
				}
			case proto.TEnded:
				var ed proto.Ended
				_ = json.Unmarshal(fr.Payload, &ed)
				endedCh <- ed
				return
			default:
			}
		}
	}()

	select {
	case ed := <-endedCh:
		if ed.ExitCode != 0 {
			t.Fatalf("exit code = %d, want 0", ed.ExitCode)
		}
	case <-time.After(3 * time.Second):
		_ = c2sW.Close()
		t.Fatal("ServeSSHExecCmd pipe mode hung waiting on background descendant stdout")
	}
	if !reaped.Load() {
		t.Fatal("Reaped hook was not called after shell exited")
	}
	if !strings.Contains(gotOut.String(), "done") {
		t.Fatalf("stdout = %q, want done", gotOut.String())
	}
	_ = c2sW.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeSSHExecCmd: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeSSHExecCmd did not exit")
	}
}

type failingOutputFrameWriter struct {
	mu      sync.Mutex
	failErr error
	onlyOut bool
}

func (f *failingOutputFrameWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Proto frames start with a 1-byte type header after the 4-byte length.
	if len(p) >= 5 {
		typ := proto.Type(p[4])
		if typ == proto.TOutput {
			return 0, f.failErr
		}
		if !f.onlyOut && typ != proto.TResponse {
			return 0, f.failErr
		}
	}
	return len(p), nil
}

func TestServeSSHExecCancelsAndErrorsOnOutputWriteFailure(t *testing.T) {
	t.Run("cancels running command when output stream breaks", func(t *testing.T) {
		c2sR, c2sW := io.Pipe()
		defer c2sW.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "echo boom; sleep 10")
		fw := &failingOutputFrameWriter{failErr: io.ErrClosedPipe}
		start := time.Now()
		err := ServeSSHExecCmd(cmd, cancel, 1, api.SSHExecArgs{Command: "boom"}, c2sR, bufio.NewReader(c2sR), proto.NewWriter(fw), ExecHooks{})
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("ServeSSHExecCmd err = %v, want io.ErrClosedPipe", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("ServeSSHExecCmd took %v after output write failure, want immediate cancel", elapsed)
		}
	})

	t.Run("returns output write error even when command exits quickly", func(t *testing.T) {
		c2sR, c2sW := io.Pipe()
		defer c2sW.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "echo lost-output")
		fw := &failingOutputFrameWriter{failErr: io.ErrShortWrite, onlyOut: true}
		err := ServeSSHExecCmd(cmd, cancel, 1, api.SSHExecArgs{Command: "lost"}, c2sR, bufio.NewReader(c2sR), proto.NewWriter(fw), ExecHooks{})
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("ServeSSHExecCmd err = %v, want io.ErrShortWrite", err)
		}
	})

	// When the client stops reading stdout after the initial OK response,
	// drain timeout must interrupt the blocked output pump so ServeSSHExecCmd
	// exits cleanly in both pipe and PTY modes (Codex #5).
	for _, usePTY := range []bool{false, true} {
		name := "drain_timeout_interrupts_blocked_pipe_writer"
		if usePTY {
			name = "drain_timeout_interrupts_blocked_pty_writer"
		}
		t.Run(name, func(t *testing.T) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			defer c2sW.Close()
			defer s2cR.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'hello-from-exec\\n'; exit 0")
			errCh := make(chan error, 1)
			go func() {
				errCh <- ServeSSHExecCmd(cmd, cancel, 1, api.SSHExecArgs{
					Command: "hello",
					PTY:     usePTY,
					Cols:    80,
					Rows:    24,
				}, c2sR, bufio.NewReader(c2sR), proto.NewWriter(s2cW), ExecHooks{})
			}()

			// Consume only the initial OK TResponse, leaving TOutput unread.
			r := bufio.NewReader(s2cR)
			if fr, rerr := proto.Read(r); rerr != nil || fr.Type != proto.TResponse {
				t.Fatalf("first frame = %v, %v", fr.Type, rerr)
			}

			select {
			case err := <-errCh:
				if err == nil {
					t.Fatal("ServeSSHExecCmd returned nil with unread output pipe, want write error")
				}
			case <-time.After(3 * time.Second):
				_ = s2cR.Close()
				t.Fatal("ServeSSHExecCmd hung in output drain when client stopped reading")
			}
		})
	}
}

func TestRunSSHExecPipeAndPTY(t *testing.T) {
	work := t.TempDir()
	const id = "exectest"
	saveTestManifest(t, id, work)

	// 1. Pipe mode: separate stdout, stderr, stdin EOF, and non-zero exit code.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		defer c2sR.Close()
		defer s2cW.Close()
		errCh <- RunSSHExec(id, c2sR, s2cW)
	}()
	w := proto.NewWriter(c2sW)
	r := bufio.NewReader(s2cR)
	argsBytes, _ := json.Marshal(api.SSHExecArgs{
		Command: "cat; echo err-line >&2; exit 7",
	})
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TResponse {
		t.Fatalf("first frame = %v, %v", f.Type, err)
	}
	_ = w.Write(proto.TInput, []byte("from-stdin\n"))
	_ = w.Write(proto.TInput, nil) // EOF

	var stdout, stderr bytes.Buffer
	var ended proto.Ended
	for {
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		switch f.Type {
		case proto.TOutput:
			if len(f.Payload) > 1 {
				switch f.Payload[0] {
				case SSHStreamStdout:
					stdout.Write(f.Payload[1:])
				case SSHStreamStderr:
					stderr.Write(f.Payload[1:])
				}
			}
		case proto.TEnded:
			_ = json.Unmarshal(f.Payload, &ended)
			goto donePipe
		default:
		}
	}
donePipe:
	_ = c2sW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("RunSSHExec pipe: %v", err)
	}
	if stdout.String() != "from-stdin\n" || stderr.String() != "err-line\n" || ended.ExitCode != 7 {
		t.Errorf("stdout=%q stderr=%q exit=%d", stdout.String(), stderr.String(), ended.ExitCode)
	}

	// 2. PTY mode: runs in work dir with resize.
	c2sR2, c2sW2 := io.Pipe()
	s2cR2, s2cW2 := io.Pipe()
	errCh2 := make(chan error, 1)
	go func() {
		defer c2sR2.Close()
		defer s2cW2.Close()
		errCh2 <- RunSSHExec(id, c2sR2, s2cW2)
	}()
	w2 := proto.NewWriter(c2sW2)
	r2 := bufio.NewReader(s2cR2)
	ptyArgs, _ := json.Marshal(api.SSHExecArgs{Command: "pwd", PTY: true, Term: "xterm-256color", Cols: 100, Rows: 30})
	_ = w2.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: ptyArgs})
	if f, err := proto.Read(r2); err != nil || f.Type != proto.TResponse {
		t.Fatalf("pty response = %v, %v", f.Type, err)
	}
	_ = w2.WriteJSON(proto.TResize, proto.Resize{Cols: 120, Rows: 40})
	var ptyOut bytes.Buffer
	var ptyEnded proto.Ended
	for {
		f, err := proto.Read(r2)
		if err != nil {
			t.Fatalf("pty read: %v", err)
		}
		if f.Type == proto.TOutput && len(f.Payload) > 1 {
			ptyOut.Write(f.Payload[1:])
		}
		if f.Type == proto.TEnded {
			_ = json.Unmarshal(f.Payload, &ptyEnded)
			break
		}
	}
	_ = c2sW2.Close()
	if err := <-errCh2; err != nil {
		t.Fatalf("RunSSHExec pty: %v", err)
	}
	if !strings.Contains(ptyOut.String(), work) || ptyEnded.ExitCode != 0 {
		t.Errorf("ptyOut=%q exit=%d, want %q", ptyOut.String(), ptyEnded.ExitCode, work)
	}
}

func TestRunSSHExecSignalWorksDespiteBlockedInput(t *testing.T) {
	work := t.TempDir()
	const id = "execsig2"
	saveTestManifest(t, id, work)

	for _, usePTY := range []bool{false, true} {
		mode := "pipe"
		if usePTY {
			mode = "pty"
		}
		t.Run(mode, func(t *testing.T) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			errCh := make(chan error, 1)
			go func() {
				defer c2sR.Close()
				defer s2cW.Close()
				errCh <- RunSSHExec(id, c2sR, s2cW)
			}()

			w := proto.NewWriter(c2sW)
			r := bufio.NewReader(s2cR)
			argsBytes, _ := json.Marshal(api.SSHExecArgs{
				Command: "sleep 30",
				PTY:     usePTY,
				Cols:    80,
				Rows:    24,
			})
			if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
				t.Fatal(err)
			}
			f, err := proto.Read(r)
			if err != nil || f.Type != proto.TResponse {
				t.Fatalf("first frame = %v, %v", f.Type, err)
			}

			// Flood 256 KiB of stdin/PTY data (exceeding OS pipe and PTY buffers)
			// followed immediately by SIGKILL.
			chunk := bytes.Repeat([]byte("x"), 32<<10)
			sendDone := make(chan error, 1)
			go func() {
				for range 8 {
					if err := w.Write(proto.TInput, chunk); err != nil {
						sendDone <- err
						return
					}
				}
				sendDone <- w.WriteJSON(proto.TEvent, api.SSHSignalEvent{Signal: "KILL"})
			}()

			endedCh := make(chan proto.Ended, 1)
			readErrCh := make(chan error, 1)
			go func() {
				for {
					fr, rerr := proto.Read(r)
					if rerr != nil {
						readErrCh <- rerr
						return
					}
					if fr.Type == proto.TEnded {
						var ed proto.Ended
						_ = json.Unmarshal(fr.Payload, &ed)
						endedCh <- ed
						return
					}
				}
			}()

			start := time.Now()
			select {
			case ed := <-endedCh:
				if ed.ExitCode == 0 {
					t.Fatalf("expected non-zero exit after SIGKILL, got %+v", ed)
				}
				if time.Since(start) > 5*time.Second {
					t.Fatalf("SIGKILL took too long: %v", time.Since(start))
				}
			case rerr := <-readErrCh:
				t.Fatalf("read frame: %v", rerr)
			case <-time.After(5 * time.Second):
				_ = c2sW.Close()
				t.Fatal("ssh-exec blocked on full stdin/PTY buffer and ignored SIGKILL")
			}

			_ = c2sW.Close()
			<-sendDone
			select {
			case err := <-errCh:
				if err != nil {
					t.Fatalf("RunSSHExec(%s): %v", mode, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("RunSSHExec(%s) did not return after TEnded", mode)
			}
		})
	}
}
