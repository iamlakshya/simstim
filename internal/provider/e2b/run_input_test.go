package e2b

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

// In stream mode, a StreamInput request that ends with an error part way:
// Run says that the input failed, and kills the command, which got no EOF and
// so never took the part for all of its input.
func TestEnvdRunFailsWhenTheInputStreamIsCut(t *testing.T) {
	e, envd := envdFor(t, true)
	envd.mu.Lock()
	envd.cutStream = 32 << 10
	envd.mu.Unlock()
	file := filepath.Join(t.TempDir(), "in")
	out, err := e.Run(context.Background(), fmt.Sprintf("cat > %q; echo done", file), strings.NewReader(strings.Repeat("x", 1<<20)))
	if !strings.Contains(rendered(err), "the link broke") || strings.Contains(string(out), "done") {
		t.Fatalf("Run = %q, %v, want the cut input and no EOF", out, err)
	}
	if slices.Contains(envd.Paths(), "CloseStdin") {
		t.Fatal("an EOF was sent after a cut input")
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// In stream mode, a StreamInput request that envd does not read: Run gives up
// after the stall limit, sends no EOF before the input, and kills the
// command. It never reports success.
func TestEnvdRunFailsWhenTheInputStreamIsNotRead(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	e, envd := envdFor(t, true)
	envd.mu.Lock()
	envd.gate = make(chan struct{}) // the request is not read
	envd.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // a stall that regresses fails, and does not hang
	defer cancel()
	_, err := e.Run(ctx, "cat > /dev/null", strings.NewReader(strings.Repeat("x", 16<<20)))
	if !strings.Contains(rendered(err), "took no input for 300ms") {
		t.Fatalf("Run = %v, want the stalled stream", err)
	}
	if slices.Contains(envd.Paths(), "CloseStdin") {
		t.Fatal("an EOF was sent before the input")
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// In stream mode, envd reads the request slowly and steadily, through a
// buffer of 1 MiB that is still full when the transport has read the pipe's
// EOF. During the stream the transport's reads of the pipe are the progress,
// and after EOF Close waits the stall limit plus streamTransitWait for the
// buffered input to reach envd and for envd to answer. Close starts with at
// least 400 ms of buffered input left, twice the 200 ms stall limit, so a
// Close without the transit bound would fail early.
func TestEnvdRunFollowsASlowSteadyStream(t *testing.T) {
	shortStall(t, 200*time.Millisecond)
	e, envd := envdFor(t, true)
	envd.mu.Lock()
	envd.streamRate = 2560 << 10 // 64 KiB every 25 ms
	envd.mu.Unlock()
	in := strings.Repeat("x", 5<<18) // 1.7 MiB in base64: more than the buffer
	out, err := e.Run(context.Background(), "wc -c", strings.NewReader(in))
	if err != nil || strings.TrimSpace(string(out)) != fmt.Sprint(len(in)) {
		t.Fatalf("Run = %q, %v, want all %d bytes of the input", out, err, len(in))
	}
}

// When a buffer on the path holds more than the transit bound covers, Close
// gives up early, safely: it sends no CloseStdin, kills the command, and Run
// reports no success.
func TestEnvdRunGivesUpSafelyWhenABufferExceedsTransit(t *testing.T) {
	shortStall(t, 120*time.Millisecond)
	shortTransit(t, 60*time.Millisecond)
	e, envd := envdFor(t, true)
	envd.mu.Lock()
	envd.streamRate = 2 << 20 // 1 MiB buffered takes 500 ms, past the 180 ms bound
	envd.mu.Unlock()
	file := filepath.Join(t.TempDir(), "in")
	in := strings.Repeat("x", 5<<18)
	out, err := e.Run(context.Background(), fmt.Sprintf("cat > %q; echo done", file), strings.NewReader(in))
	if !strings.Contains(rendered(err), "did not answer the StreamInput request for 180ms after its last byte") || strings.Contains(string(out), "done") {
		t.Fatalf("Run = %q, %v, want early stall and no success", out, err)
	}
	if slices.Contains(envd.Paths(), "CloseStdin") {
		t.Fatal("an EOF was sent after Close gave up early")
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// In stream mode, envd stops reading part way and keeps the connection: Run
// fails at the stall limit, sends no EOF, and kills the command.
func TestEnvdRunFailsWhenTheInputStreamStops(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	e, envd := envdFor(t, true)
	envd.mu.Lock()
	envd.stopStream = 1 << 20
	envd.mu.Unlock()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // a stall that regresses fails, and does not hang
	defer cancel()
	_, err := e.Run(ctx, "cat > /dev/null", strings.NewReader(strings.Repeat("x", 16<<20)))
	if !strings.Contains(rendered(err), "took no input for 300ms") {
		t.Fatalf("Run = %v, want the stall", err)
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Fatalf("Run failed after %v, with a stall limit of 300ms", took)
	}
	if slices.Contains(envd.Paths(), "CloseStdin") {
		t.Fatal("an EOF was sent after a stalled input")
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// In stream mode, a StreamInput request that envd reads late, but before the
// stall limit: Run sends the EOF only after the whole input, so the command
// takes all of it.
func TestEnvdRunWaitsForAStreamReadLate(t *testing.T) {
	e, envd := envdFor(t, true)
	gate := make(chan struct{})
	envd.mu.Lock()
	envd.gate = gate // the request is read late
	envd.mu.Unlock()
	late := time.AfterFunc(300*time.Millisecond, func() { close(gate) })
	defer late.Stop()
	in := strings.Repeat("x", 3*chunk)
	out, err := e.Run(context.Background(), "wc -c", strings.NewReader(in))
	if err != nil || strings.TrimSpace(string(out)) != fmt.Sprint(len(in)) {
		t.Fatalf("Run = %q, %v, want all %d bytes of the input", out, err, len(in))
	}
}

// eofWrapper gives part of the input, then an error that wraps io.EOF. Only
// io.EOF itself ends a reader's input, as for io.Copy.
type eofWrapper struct{ part []byte }

func (r *eofWrapper) Read(b []byte) (int, error) {
	if len(r.part) == 0 {
		return 0, fmt.Errorf("read the upload: %w", io.EOF)
	}
	n := copy(b, r.part)
	r.part = r.part[n:]
	return n, nil
}

// A reader whose error wraps io.EOF has failed: Run says so, and sends no
// EOF.
func TestEnvdRunFailsOnAReaderErrorThatWrapsEOF(t *testing.T) {
	e, envd := envdFor(t, false)
	file := filepath.Join(t.TempDir(), "in")
	out, err := e.Run(context.Background(), fmt.Sprintf("cat > %q; echo done", file), &eofWrapper{part: []byte("part of the input\n")})
	if !strings.HasPrefix(rendered(err), "Error: cannot read the input of a command") || strings.Contains(string(out), "done") {
		t.Fatalf("Run = %q, %v, want the reader's failure", out, err)
	}
	if slices.Contains(envd.Paths(), "CloseStdin") {
		t.Fatal("an EOF was sent after the reader failed")
	}
}

// Run's error ends with the command's stderr, also when ctx ended and when
// the input failed (the Transport's contract).
func TestEnvdRunKeepsTheStderrTail(t *testing.T) {
	old := runRead
	t.Cleanup(func() { runRead = old })
	hasReason := func(p *proc) bool { return strings.Contains(p.Stderr(), "the-reason") }
	t.Run("ctx ended", func(t *testing.T) {
		e, _ := envdFor(t, false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runRead = func(p *proc) ([]byte, error) {
			waitFor(t, "the command's stderr", func() bool { return hasReason(p) })
			cancel()
			return io.ReadAll(p.Stdout())
		}
		_, err := e.Run(ctx, "echo the-reason >&2; exec sleep 30", nil)
		if !errors.Is(err, context.Canceled) || !strings.HasSuffix(err.Error(), ": the-reason") {
			t.Fatalf("Run = %v, want the end of ctx and the stderr", err)
		}
	})
	t.Run("input failed", func(t *testing.T) {
		shortStall(t, 300*time.Millisecond)
		e, envd := envdFor(t, false)
		envd.mu.Lock()
		envd.gate = make(chan struct{}) // no SendInput call ends
		envd.mu.Unlock()
		runRead = func(p *proc) ([]byte, error) {
			waitFor(t, "the command's stderr", func() bool { return hasReason(p) })
			return io.ReadAll(p.Stdout())
		}
		_, err := e.Run(context.Background(), "echo the-reason >&2; cat > /dev/null", strings.NewReader(strings.Repeat("x", 3*chunk)))
		if got := rendered(err); !strings.Contains(got, "no SendInput call ended for 300ms: the-reason\n") || !strings.Contains(got, "\nTry: ") {
			t.Fatalf("Run's error, as the CLI shows it:\n%s", got)
		}
	})
}

// The reader fails, and ctx ends while envd holds the input's SIGKILL. The
// error that the CLI shows still ends with the command's stderr, once, and
// the error wraps both the cause of the end of ctx and the reader's error.
func TestEnvdRunKeepsTheStderrTailWhenCtxEndsAfterAnInputFailure(t *testing.T) {
	e, envd := envdFor(t, false)
	killGate := make(chan struct{})
	envd.mu.Lock()
	envd.killGate = killGate
	envd.mu.Unlock()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	stopped := errors.New("stopped by the test")
	old := runRead
	t.Cleanup(func() { runRead = old })
	runRead = func(p *proc) ([]byte, error) {
		waitFor(t, "the command's stderr", func() bool { return strings.Contains(p.Stderr(), "the-reason") })
		// The input's SIGKILL comes after the input's error is kept.
		waitFor(t, "the input's SIGKILL", func() bool { return len(signals(envd)) > 0 })
		cancel(stopped)
		close(killGate)
		return io.ReadAll(p.Stdout())
	}
	_, err := e.Run(ctx, "echo the-reason >&2; cat > /dev/null", &failingReader{part: []byte("part of the input\n")})
	got := rendered(err)
	if !strings.HasPrefix(got, "Error: cannot read the input of a command") || !strings.Contains(got, ": the-reason\n\nTry: ") {
		t.Fatalf("Run's error, as the CLI shows it:\n%s", got)
	}
	if !errors.Is(err, stopped) || !errors.Is(err, errDisk) {
		t.Fatalf("Run = %v, want the cause of the end of ctx and the reader's error", err)
	}
	if n := strings.Count(err.Error(), "the-reason"); n != 1 {
		t.Fatalf("Run = %v, with the stderr %d times, want once", err, n)
	}
}

// A command that fails says so with its stderr at the end, and with nothing
// after its status when its stderr is empty.
func TestEnvdRunEndsItsErrorWithTheStderrOnly(t *testing.T) {
	e, _ := envdFor(t, false)
	for script, end := range map[string]string{
		"exit 3":                      "exit status 3",
		"echo the-reason >&2; exit 3": "exit status 3: the-reason",
	} {
		_, err := e.Run(context.Background(), script, nil)
		if err == nil || !strings.HasSuffix(err.Error(), end) {
			t.Errorf("Run(%q) = %v, want it to end with %q", script, err, end)
		}
	}
}

// A stream that breaks while the input is still being sent: Run reports the
// broken stream. Its own kill then cuts the input, which is no input error.
func TestEnvdRunReportsABrokenStreamDuringInput(t *testing.T) {
	e, envd := envdFor(t, false)
	envd.mu.Lock()
	envd.drop = true
	envd.gate = make(chan struct{}) // no SendInput call ends
	envd.mu.Unlock()
	_, err := e.Run(context.Background(), "cat > /dev/null", strings.NewReader(strings.Repeat("x", 3<<20)))
	if !errors.Is(err, client.ErrUnreachable) || rendered(err) != "" {
		t.Fatalf("Run = %v, want the broken stream", err)
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// blockedReader blocks until the test ends, and says when it is first read.
type blockedReader struct {
	reading chan struct{}
	once    sync.Once
	done    chan struct{}
}

func (r *blockedReader) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.reading) })
	<-r.done
	return 0, io.EOF
}

// A reader that blocks for ever, then ctx ends: Run returns once the kill is
// answered and inputWait has passed. The copy's goroutine ends with its
// reader.
func TestEnvdRunDoesNotWaitForABlockedReader(t *testing.T) {
	old := inputWait
	inputWait = 300 * time.Millisecond
	t.Cleanup(func() { inputWait = old })
	e, envd := envdFor(t, false)
	r := &blockedReader{reading: make(chan struct{}), done: make(chan struct{})}
	t.Cleanup(func() { close(r.done) })
	ctx, cancel := context.WithCancelCause(context.Background())
	stopped := errors.New("stopped by the test")
	ran := make(chan error, 1)
	go func() {
		_, err := e.Run(ctx, "cat > /dev/null", r)
		ran <- err
	}()
	<-r.reading // Run has started the command, and copies its input
	start := time.Now()
	cancel(stopped)
	select {
	case err := <-ran:
		if !errors.Is(err, stopped) {
			t.Fatalf("Run = %v, want the cause of the end of ctx", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run waited for a reader that blocks")
	}
	t.Logf("Run returned %v after ctx ended", time.Since(start).Round(time.Millisecond))
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}
