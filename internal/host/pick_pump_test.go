package host

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/term"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

type errOutWriter struct{ err error }

func (f errOutWriter) Write([]byte) (int, error) { return 0, f.err }

func TestPickPumpTerminatesOnOutputWriteError(t *testing.T) {
	writeErr := errors.New("broken tty pipe")
	p := &pickPump{
		out:     errOutWriter{err: writeErr},
		size:    func() (int, int) { return 80, 24 },
		tracker: term.NewTracker(),
	}
	// TSnapshot write error terminates attach and does NOT advance tracker modes.
	snap := []byte("\x1b[?1049hhello")
	_, done, err := p.frame(proto.Frame{Type: proto.TSnapshot, Payload: snap})
	if !done || !errors.Is(err, writeErr) {
		t.Fatalf("frame(TSnapshot, failing out) = (done=%v, err=%v), want (true, %v)", done, err, writeErr)
	}
	if p.tracker.M.AltScreen {
		t.Fatal("tracker advanced despite output write failure")
	}

	// TOutput write error also terminates attach without advancing tracker.
	outPayload := proto.EncodeOutput(0, []byte("\x1b[?1049hworld"))
	_, done, err = p.frame(proto.Frame{Type: proto.TOutput, Payload: outPayload})
	if !done || !errors.Is(err, writeErr) {
		t.Fatalf("frame(TOutput, failing out) = (done=%v, err=%v), want (true, %v)", done, err, writeErr)
	}
	if p.tracker.M.AltScreen {
		t.Fatal("tracker advanced despite TOutput write failure")
	}
}

type fakeStuckCancelReader struct {
	unblock chan struct{}
	closed  atomic.Bool
}

func (f *fakeStuckCancelReader) Read([]byte) (int, error) {
	<-f.unblock
	return 0, io.EOF
}

func (f *fakeStuckCancelReader) Cancel() bool { return false }

func (f *fakeStuckCancelReader) Close() error {
	f.closed.Store(true)
	return nil
}

func TestAttachTerminalHoldsStuckReaderAndRefusesMenuHandoff(t *testing.T) {
	runDir := testhome.TempDir(t, "pstk-")
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	id := "pstk2345"
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// Minimal holder server that completes hello/attach and sends TEnded.
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := proto.NewWriter(conn)
		if _, err := proto.Read(r); err != nil {
			return
		}
		_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "holder"})
		if _, err := proto.Read(r); err != nil {
			return
		}
		_ = w.WriteJSON(proto.TEnded, proto.Ended{ExitCode: 0})
	}()

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inR.Close(); _ = inW.Close() })
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outR.Close(); _ = outW.Close() })
	go func() { _, _ = io.Copy(io.Discard, outR) }()

	fakeCR := &fakeStuckCancelReader{unblock: make(chan struct{})}
	oldOpen := openPickReader
	openPickReader = func(io.Reader) (cancelreader.CancelReader, error) { return fakeCR, nil }
	t.Cleanup(func() {
		openPickReader = oldOpen
		select {
		case <-fakeCR.unblock:
		default:
			close(fakeCR.unblock)
		}
		_ = keyread.CheckStuck(inR)
	})

	_, err = attachTerminal(bufio.NewReader(inR), inR, outW, id, pickDetach)
	if !errors.Is(err, keyread.ErrStuck) {
		t.Fatalf("attachTerminal with uncancellable reader = %v, want ErrStuck", err)
	}
	if fakeCR.closed.Load() {
		t.Fatal("attachTerminal closed CancelReader while readInput was still blocked in Read")
	}
	if err := keyread.CheckStuck(inR); !errors.Is(err, keyread.ErrStuck) {
		t.Fatalf("keyread.CheckStuck while blocked = %v, want ErrStuck", err)
	}

	// Once the blocked read finishes, CheckStuck closes the old reader and clears stuck state.
	close(fakeCR.unblock)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := keyread.CheckStuck(inR); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := keyread.CheckStuck(inR); err != nil {
		t.Fatalf("keyread.CheckStuck after unblock = %v, want nil", err)
	}
	if !fakeCR.closed.Load() {
		t.Fatal("keyread.CheckStuck did not close the released CancelReader")
	}
}

// TestPickPumpDeadlinesEOFFlushAndMalformedError verifies Agy #16, Codex #15,
// and Codex #16.
func TestPickPumpDeadlinesEOFFlushAndMalformedError(t *testing.T) {
	t.Run("hello_deadline", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		// Read THello and stall without replying.
		go func() {
			_, _ = proto.Read(bufio.NewReader(holder))
		}()
		p := &pickPump{
			conn:         conn,
			out:          &syncBuffer{},
			size:         func() (int, int) { return 80, 24 },
			helloTimeout: 80 * time.Millisecond,
		}
		start := time.Now()
		_, err := p.run("s1", make(chan []byte))
		if err == nil {
			t.Fatal("expected hello timeout error, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("pickPump.hello stalled for %v despite helloTimeout", elapsed)
		}
	})

	t.Run("eof_flushes_pending_filter_bytes", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		got, _ := fakeHolder(t, holder, proto.Attached{Session: "s1", Mode: "full"})
		p := &pickPump{
			conn: conn,
			out:  &syncBuffer{},
			size: func() (int, int) { return 80, 24 },
		}
		input := make(chan []byte, 2)
		// Unfinished CSI sequence followed immediately by EOF must be flushed byte-exact.
		input <- []byte{0x1b, '['}
		close(input)
		if _, err := p.run("s1", input); err != nil {
			t.Fatalf("pickPump.run on EOF: %v", err)
		}
		f := expectFrame(t, got, proto.TInput)
		if string(f.Payload) != "\x1b[" {
			t.Fatalf("flushed bytes = %q, want %q", f.Payload, "\x1b[")
		}
	})

	t.Run("malformed_terror_fallback", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		fakeHolder(t, holder, proto.Attached{Session: "s1", Mode: "full"},
			proto.Frame{Type: proto.TError, Payload: []byte("{not-json")})
		p := &pickPump{
			conn: conn,
			out:  &syncBuffer{},
			size: func() (int, int) { return 80, 24 },
		}
		_, err := p.run("s1", make(chan []byte))
		if err == nil || !strings.Contains(err.Error(), "malformed error") {
			t.Fatalf("pickPump(malformed TError) = %v, want non-empty malformed error", err)
		}
	})

	t.Run("write_deadline_breaks_stalled_holder", func(t *testing.T) {
		holder, conn := net.Pipe()
		defer holder.Close()
		defer conn.Close()
		// Complete handshake + TAttach, then stop reading from holder so
		// synchronous net.Pipe writes block until writeTimeout fires.
		ready := make(chan struct{})
		go func() {
			r, w := bufio.NewReader(holder), proto.NewWriter(holder)
			if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
				return
			}
			_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "holder"})
			if f, err := proto.Read(r); err != nil || f.Type != proto.TAttach {
				return
			}
			_ = w.WriteJSON(proto.TAttached, proto.Attached{Session: "s1", Mode: "full"})
			close(ready)
			// Intentionally stop reading from holder.
			time.Sleep(time.Second)
		}()
		p := &pickPump{
			conn:         conn,
			out:          &syncBuffer{},
			size:         func() (int, int) { return 80, 24 },
			writeTimeout: 80 * time.Millisecond,
		}
		input := make(chan []byte, 1)
		done := make(chan error, 1)
		go func() {
			_, err := p.run("s1", input)
			done <- err
		}()
		<-ready
		input <- []byte("hello")
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected write timeout error on stalled holder, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("pickPump hung on stalled socket write despite writeTimeout")
		}
	})
}
