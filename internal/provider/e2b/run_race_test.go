package e2b

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// ctx ends after the command ended well, and its kill closes the output pipe
// before Run reads it: Run's error says that ctx ended, not only that the pipe
// was closed.
func TestEnvdRunSaysCtxEndedWhenItClosedTheOutput(t *testing.T) {
	e, _ := envdFor(t, false)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	stopped := errors.New("stopped by the test")
	old := runRead
	t.Cleanup(func() { runRead = old })
	runRead = func(p *proc) ([]byte, error) {
		<-p.done // the command and its stream ended well
		cancel(stopped)
		waitFor(t, "the kill", p.killing.Load)
		p.Kill() // waits for the kill, which closed the pipe
		return io.ReadAll(p.Stdout())
	}
	_, err := e.Run(ctx, "true", nil)
	if !errors.Is(err, stopped) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Run = %v, want the cause of the end of ctx, and the closed pipe", err)
	}
}

// raceEnvd answers Start with a command that prints a line and ends when the
// test says, so that its end can race the end of ctx.
type raceEnvd struct {
	mu      sync.Mutex
	sigs    int
	ready   chan struct{}
	proceed chan struct{}
}

func newRaceEnvd(t *testing.T) (*raceEnvd, *Envd) {
	r := &raceEnvd{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/Start"):
			_, _, _ = readEnvelope(req.Body)
			r.mu.Lock()
			ready, proceed := r.ready, r.proceed
			r.mu.Unlock()
			w.Header().Set("Content-Type", contentStream)
			w.WriteHeader(http.StatusOK)
			fw := &flushWriter{w: w}
			fw.send(0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 42}}})
			ready <- struct{}{}
			select {
			case <-proceed:
			case <-req.Context().Done():
				return
			}
			fw.send(0, map[string]any{"event": map[string]any{"data": map[string]any{"stdout": []byte("hi\n")}}})
			fw.send(0, map[string]any{"event": map[string]any{"end": map[string]any{"exited": true}}})
			fw.send(flagEndStream, map[string]any{})
		case strings.HasSuffix(req.URL.Path, "/SendSignal"):
			r.mu.Lock()
			r.sigs++
			r.mu.Unlock()
			_, _ = w.Write([]byte("{}"))
		default:
			_, _ = w.Write([]byte("{}"))
		}
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return r, &Envd{URL: srv.URL, HTTP: srv.Client(), SandboxID: "x"}
}

// ctx ends as the command ends, in every order: Run never kills twice, never
// after it returned, and a success has the whole output. A failure says that
// ctx ended, even when what broke was the read of the output.
func TestEnvdRunWhenCtxEndsAsTheCommandEnds(t *testing.T) {
	r, e := newRaceEnvd(t)
	rng := rand.New(rand.NewPCG(5, 6))
	for i := range 50 {
		r.mu.Lock()
		r.sigs = 0
		r.ready = make(chan struct{}, 1)
		r.proceed = make(chan struct{})
		ready, proceed := r.ready, r.proceed
		r.mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		type result struct {
			out []byte
			err error
		}
		ran := make(chan result, 1)
		go func() { out, err := e.Run(ctx, "x", nil); ran <- result{out, err} }()
		<-ready
		d1, d2 := time.Duration(rng.IntN(300))*time.Microsecond, time.Duration(rng.IntN(300))*time.Microsecond
		go func() { time.Sleep(d1); cancel() }()
		go func() { time.Sleep(d2); close(proceed) }()
		var got result
		select {
		case got = <-ran:
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: Run did not return", i)
		}
		r.mu.Lock()
		atReturn := r.sigs
		r.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		r.mu.Lock()
		later := r.sigs
		r.mu.Unlock()
		switch {
		case later > 1:
			t.Fatalf("round %d: %d kills", i, later)
		case later != atReturn:
			t.Fatalf("round %d: a kill after Run returned", i)
		case got.err == nil && string(got.out) != "hi\n":
			t.Fatalf("round %d: success with %q", i, got.out)
		case got.err != nil && !errors.Is(got.err, context.Canceled):
			t.Fatalf("round %d: Run = %v, want it to say that ctx ended", i, got.err)
		}
		cancel()
	}
}

// Cancellation or failure after Start's body has gone out, before StartEvent
// gives a process ID, kills the command synchronously by its Start tag before
// Start returns. An already-cancelled context sends neither Start nor
// SendSignal.
func TestRunCancelsBeforeStartEventKillsByTag(t *testing.T) {
	t.Run("already cancelled ctx", func(t *testing.T) {
		e, envd := envdFor(t, false)
		ctx, cancel := context.WithCancelCause(context.Background())
		stopped := errors.New("stopped before start")
		cancel(stopped)
		_, err := e.Run(ctx, "echo nope", nil)
		if !errors.Is(err, stopped) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want stopped and Canceled", err)
		}
		if paths := envd.Paths(); len(paths) != 0 {
			t.Fatalf("paths = %v, want no Start or SendSignal", paths)
		}
	})

	for _, tc := range []struct {
		name        string
		afterHeader bool
	}{
		{"before response headers", false},
		{"before StartEvent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, envd := envdFor(t, false)
			envd.mu.Lock()
			if tc.afterHeader {
				envd.startGate = make(chan struct{})
			} else {
				envd.startHeaderGate = make(chan struct{})
			}
			envd.mu.Unlock()

			started := filepath.Join(t.TempDir(), "started")
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			ran := make(chan error, 1)
			go func() {
				_, err := e.Run(ctx, fmt.Sprintf("echo yes > %q; exec sleep 30", started), nil)
				ran <- err
			}()

			waitFor(t, "the command's start before StartEvent", func() bool {
				if tc.afterHeader && !envd.inStartGate.Load() {
					return false
				}
				b, err := os.ReadFile(started)
				return err == nil && string(b) == "yes\n"
			})

			stopped := errors.New("stopped before StartEvent")
			cancel(stopped)
			var err error
			select {
			case err = <-ran:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return in 5s after ctx ended")
			}
			if !errors.Is(err, stopped) {
				t.Fatalf("Run = %v, want the cause of the end of ctx", err)
			}

			envd.mu.Lock()
			tags := slices.Clone(envd.tags)
			reqs := slices.Clone(envd.sigReqs)
			var c *fakeCmd
			if len(tags) == 1 {
				c = envd.byTag[tags[0]]
			}
			envd.mu.Unlock()

			if len(tags) != 1 || !strings.HasPrefix(tags[0], brand.Name+"-") {
				t.Fatalf("tags = %v, want one tagged Start", tags)
			}
			want := signalRequest{Process: selector{Tag: tags[0]}, Signal: "SIGNAL_SIGKILL"}
			if len(reqs) != 1 || reqs[0] != want {
				t.Fatalf("signal requests = %+v, want [%+v]", reqs, want)
			}
			if c == nil {
				t.Fatal("fake envd did not record the command by tag")
			}
			select {
			case <-c.ended:
			default:
				t.Fatal("the spawned command was still running when Run returned")
			}
			if c.status != "signal killed" {
				t.Fatalf("command status = %q, want signal killed", c.status)
			}
		})
	}

	t.Run("signal arrives before Start launches", func(t *testing.T) {
		e, envd := envdFor(t, false)
		tag := brand.Name + "-pretag"
		if err := e.unary(context.Background(), "SendSignal", signalRequest{
			Process: selector{Tag: tag},
			Signal:  "SIGNAL_SIGKILL",
		}); err != nil {
			t.Fatal(err)
		}
		ran := filepath.Join(t.TempDir(), "ran")
		msg, err := json.Marshal(startRequest{
			Process: processConfig{Cmd: "/bin/sh", Args: []string{"-c", fmt.Sprintf("echo ran > %q", ran)}},
			Tag:     tag,
			Stdin:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		if err := writeEnvelope(&body, 0, msg); err != nil {
			t.Fatal(err)
		}
		req, err := e.request(context.Background(), "Start", &body, true)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if _, statErr := os.Stat(ran); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stat %s = %v, want pre-signalled tag not to run", ran, statErr)
		}
		envd.mu.Lock()
		c := envd.byTag[tag]
		envd.mu.Unlock()
		if c != nil {
			t.Fatal("pre-signalled tag spawned a wrapper")
		}
	})
}
