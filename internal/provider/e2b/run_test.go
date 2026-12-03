package e2b

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func signals(envd *fakeEnvd) []string {
	envd.mu.Lock()
	defer envd.mu.Unlock()
	return slices.Clone(envd.sigs)
}

// envd keeps a command running when its request drops, so when ctx ends, Run
// returns only after envd has answered its SIGKILL. Its error says why ctx
// ended.
func TestEnvdRunWaitsForTheKillWhenCtxEnds(t *testing.T) {
	e, envd := envdFor(t, false)
	killGate := make(chan struct{})
	envd.mu.Lock()
	envd.killGate = killGate
	envd.mu.Unlock()
	started := filepath.Join(t.TempDir(), "started")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ran := make(chan error, 1)
	go func() {
		// The input reaches the command only after Start has returned, so
		// the file says that the end of ctx will kill it.
		_, err := e.Run(ctx, fmt.Sprintf("read go; echo yes > %q; exec sleep 30", started), strings.NewReader("go\n"))
		ran <- err
	}()
	waitFor(t, "the command's start", func() bool {
		b, err := os.ReadFile(started)
		return err == nil && string(b) == "yes\n"
	})
	stopped := errors.New("stopped by the test")
	cancel(stopped)
	waitFor(t, "the kill", func() bool { return len(signals(envd)) > 0 })
	select {
	case err := <-ran:
		t.Fatalf("Run returned (%v) before envd answered the kill", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(killGate)
	err := <-ran
	if !errors.Is(err, stopped) {
		t.Fatalf("Run = %v, want the cause of the end of ctx", err)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// A stream that breaks while ctx lives: envd keeps the command, so Run kills
// it before it returns.
func TestEnvdRunKillsTheCommandWhenTheStreamBreaks(t *testing.T) {
	e, envd := envdFor(t, false)
	envd.mu.Lock()
	envd.drop = true
	envd.mu.Unlock()
	_, err := e.Run(context.Background(), "exec sleep 30", nil)
	if !errors.Is(err, client.ErrUnreachable) {
		t.Fatalf("Run = %v, want ErrUnreachable", err)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals when Run returned = %v, want one SIGKILL", sigs)
	}
}

// A command with an exit status needs no kill.
func TestEnvdRunSendsNoKillAfterTheExit(t *testing.T) {
	e, envd := envdFor(t, false)
	if _, err := e.Run(context.Background(), "echo ok", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Run(context.Background(), "exit 3", nil); err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("Run = %v, want exit status 3", err)
	}
	if sigs := signals(envd); len(sigs) != 0 {
		t.Fatalf("signals = %v, want none", sigs)
	}
}

// Input that stalls for good: Run says that the input could not be sent, and
// kills the command, which would wait for the rest of it for ever. It does
// not wait for ctx to end.
func TestEnvdRunFailsAndKillsWhenInputStalls(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	e, envd := envdFor(t, false)
	envd.mu.Lock()
	envd.gate = make(chan struct{}) // no SendInput call ends
	envd.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := e.Run(ctx, "cat > /dev/null", strings.NewReader(strings.Repeat("x", 3*chunk)))
	requireInputClassification(t, err, "input_send")
	if ctx.Err() != nil {
		t.Fatalf("Run = %v after ctx ended, want the stalled input before", err)
	}
	want := "Error: cannot send the input of a command to the sandbox " + testID + ": stdin was not sent in time: no SendInput call ended for 300ms\n\n" +
		"Try: " + brand.Name + " host status cloud (says whether the sandbox runs)\n"
	if got := rendered(err); got != want {
		t.Fatalf("Run's error, as the CLI shows it:\n%s\nwant:\n%s", got, want)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// rendered is err as the CLI shows a UserError (printError in internal/cli),
// without colour; "" when err is no UserError.
func rendered(err error) string {
	var ue *client.UserError
	if !errors.As(err, &ue) {
		return ""
	}
	return "Error: " + ue.Msg + "\n\nTry: " + ue.Hint + "\n"
}

// errDisk is a reader that fails after it gave part of the input.
var errDisk = errors.New("the disk failed")

type failingReader struct{ part []byte }

func (r *failingReader) Read(b []byte) (int, error) {
	if len(r.part) == 0 {
		return 0, errDisk
	}
	n := copy(b, r.part)
	r.part = r.part[n:]
	return n, nil
}

// A reader that gives part of the input, then fails: the command gets no EOF,
// so it never takes the part for all of it, and it gets its kill. Run says
// why, even though the command could have ended well.
func TestEnvdRunFailsWhenItsInputReaderFails(t *testing.T) {
	e, envd := envdFor(t, false)
	file := filepath.Join(t.TempDir(), "in")
	out, err := e.Run(context.Background(), fmt.Sprintf("cat > %q; echo done", file), &failingReader{part: []byte("part of the input\n")})
	requireInputClassification(t, err, "input_read")
	if !errors.Is(err, errDisk) || !strings.HasPrefix(rendered(err), "Error: cannot read the input of a command for the sandbox") || !strings.Contains(rendered(err), "\nTry: Run the command again.\n") {
		t.Fatalf("Run = %q, %v, want the reader's error with a hint", out, err)
	}
	if strings.Contains(string(out), "done") {
		t.Fatalf("the command took a part of its input for all of it: %q", out)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// lateReader fails once Run has read all the output of a command that ended
// well.
type lateReader struct{ read chan *proc }

func (r *lateReader) Read([]byte) (int, error) {
	p := <-r.read
	for deadline := time.Now().Add(30 * time.Second); !p.exited() && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	return 0, errDisk
}

// A command that ends well without its input, which fails after that: Run
// never reports success after its input failed.
func TestEnvdRunNeverSucceedsAfterItsInputFailed(t *testing.T) {
	e, _ := envdFor(t, false)
	r := &lateReader{read: make(chan *proc, 1)}
	old := runRead
	t.Cleanup(func() { runRead = old })
	runRead = func(p *proc) ([]byte, error) {
		out, err := io.ReadAll(p.Stdout())
		r.read <- p
		return out, err
	}
	if _, err := e.Run(context.Background(), "true", r); !errors.Is(err, errDisk) {
		t.Fatalf("Run = %v, want the reader's error", err)
	}
}

// All the input is sent, but its EOF is not: Run says so before ctx ends, with
// a hint, and kills the command, which would wait for the EOF for ever.
func TestEnvdRunFailsWhenItsEOFFails(t *testing.T) {
	e, envd := envdFor(t, false)
	envd.mu.Lock()
	envd.failEOF = true
	envd.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := e.Run(ctx, "cat > /dev/null", strings.NewReader("all of the input"))
	if ctx.Err() != nil {
		t.Fatalf("Run = %v after ctx ended, want the failed EOF before", err)
	}
	if got := rendered(err); !strings.Contains(got, "send the end of the input: envd CloseStdin: HTTP 503: no healthy upstream") || !strings.Contains(got, "\nTry: "+brand.Name+" host status cloud") {
		t.Fatalf("Run's error, as the CLI shows it:\n%s\n(%v)", got, err)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// A command that ends on its own while its input is still being sent, as the
// install does when mkdir fails: Run reports the command's exit status, not
// an input error. envd answers the writes that follow with internal while it
// still knows the command, and with not_found after it passed on the end.
func TestEnvdRunReportsTheCommandsOwnEnd(t *testing.T) {
	for _, gone := range []bool{false, true} {
		for _, tc := range []struct {
			name, script string
			input, want  string
		}{
			{"install", "set -e; mkdir -p /dev/null/x; cat > /dev/null; echo __INSTALLED__", strings.Repeat("x", 9<<20), "exit status 1: mkdir"},
			{"exit", "exit 3", strings.Repeat("x", 4<<20), "exit status 3"},
		} {
			t.Run(fmt.Sprintf("%s/not_found=%v", tc.name, gone), func(t *testing.T) {
				e, envd := envdFor(t, false)
				envd.mu.Lock()
				envd.writeGone = gone
				envd.mu.Unlock()
				for range 5 {
					out, err := e.Run(context.Background(), tc.script, strings.NewReader(tc.input))
					if err == nil || !strings.Contains(err.Error(), tc.want) || rendered(err) != "" {
						t.Fatalf("Run = %q, %v, want %q and no input error", out, err, tc.want)
					}
				}
			})
		}
	}
}

// releasePipeOnSignal lets the fake's output readers run only after the
// signal has finished its output cut. The old close loses every queued byte.
type releasePipeOnSignal struct {
	gate chan struct{}
	once sync.Once
}

func (r *releasePipeOnSignal) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if strings.HasSuffix(req.URL.Path, "/SendSignal") {
		r.once.Do(func() { close(r.gate) })
	}
	return resp, err
}

func TestEnvdRunKeepsBufferedOutputAfterTheCommandEnds(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, gone := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream=%v/not_found=%v", stream, gone), func(t *testing.T) {
				e, f := envdFor(t, stream)
				gate := make(chan struct{})
				e.HTTP = &http.Client{Transport: &releasePipeOnSignal{gate: gate}}
				f.mu.Lock()
				f.pipeGate, f.writeGone = gate, gone
				f.mu.Unlock()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				script := "sleep 120 & printf 'out-1\\nout-2\\n'; printf 'err-1\\nerr-2\\n' >&2; exit 1"
				out, err := e.Run(ctx, script, strings.NewReader(strings.Repeat("x", 9<<20)))
				if string(out) != "out-1\nout-2\n" || err == nil || err.Error() != "exit status 1: err-1; err-2" || rendered(err) != "" {
					t.Fatalf("Run=%q,%v, rendered=%q, want ordered output and the natural exit's stderr", out, err, rendered(err))
				}
			})
		}
	}
}

func TestEnvdRunKeepsBufferedOutputAfterAnInputFailure(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			e, f := envdFor(t, stream)
			gate, inputGate := make(chan struct{}), make(chan struct{})
			e.HTTP = &http.Client{Transport: &releasePipeOnSignal{gate: gate}}
			f.mu.Lock()
			f.pipeGate, f.gate, f.failEOF = gate, inputGate, true
			f.mu.Unlock()
			ready := filepath.Join(t.TempDir(), "ready")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			type result struct {
				out []byte
				err error
			}
			done := make(chan result, 1)
			go func() {
				out, err := e.Run(ctx, fmt.Sprintf("printf 'out-1\\nout-2\\n'; printf 'err-1\\nerr-2\\n' >&2; echo ready > %q; cat > /dev/null", ready), strings.NewReader("the input"))
				done <- result{out, err}
			}()
			waitFor(t, "output before the input failure", func() bool { _, err := os.Stat(ready); return err == nil })
			close(inputGate)
			var got result
			select {
			case got = <-done:
			case <-ctx.Done():
				t.Fatal("Run did not end after the failed input")
			}
			msg := rendered(got.err)
			if string(got.out) != "out-1\nout-2\n" || !strings.Contains(msg, "CloseStdin: HTTP 503") || !strings.Contains(msg, "err-1; err-2") || !strings.Contains(msg, "\nTry: "+brand.Name+" host status cloud") {
				t.Fatalf("Run=%q,%v, rendered=%q, want buffered output, the input error and its hint", got.out, got.err, msg)
			}
		})
	}
}

// The input stalls, and its SIGKILL waits for envd's answer, when ctx ends:
// the end of ctx asks for no second SIGKILL, and Run waits for the answer to
// the first. Every path that kills shares one request.
func TestEnvdRunSendsOneKill(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	e, envd := envdFor(t, false)
	killGate := make(chan struct{})
	envd.mu.Lock()
	envd.gate = make(chan struct{}) // no SendInput call ends
	envd.killGate = killGate
	envd.mu.Unlock()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ran := make(chan error, 1)
	go func() {
		_, err := e.Run(ctx, "cat > /dev/null", strings.NewReader(strings.Repeat("x", 3*chunk)))
		ran <- err
	}()
	waitFor(t, "the input's SIGKILL", func() bool { return len(signals(envd)) > 0 })
	stopped := errors.New("stopped by the test")
	cancel(stopped)
	select {
	case err := <-ran:
		t.Fatalf("Run returned (%v) before envd answered the SIGKILL", err)
	case <-time.After(200 * time.Millisecond):
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals while the first waits = %v, want one", sigs)
	}
	close(killGate)
	if err := <-ran; !errors.Is(err, stopped) {
		t.Fatalf("Run = %v, want the cause of the end of ctx", err)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}

// The input stalls, and the command's end event comes only after endWait:
// send's SIGKILL is the only one. The kill that follows asks for none.
func TestEnvdRunSendsOneKillWhenTheEndIsLate(t *testing.T) {
	shortStall(t, 300*time.Millisecond)
	old := endWait
	endWait = 200 * time.Millisecond
	t.Cleanup(func() { endWait = old })
	e, envd := envdFor(t, false)
	envd.mu.Lock()
	envd.gate = make(chan struct{})    // no SendInput call ends
	envd.endGate = make(chan struct{}) // the end event waits
	envd.mu.Unlock()
	_, err := e.Run(context.Background(), "cat > /dev/null", strings.NewReader(strings.Repeat("x", 3*chunk)))
	if !strings.Contains(rendered(err), "no SendInput call ended") {
		t.Fatalf("Run = %v, want the stalled input", err)
	}
	if sigs := signals(envd); len(sigs) != 1 {
		t.Fatalf("signals = %v, want one SIGKILL", sigs)
	}
}
