package e2b

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/provider"
)

func TestNormalExitCleansUpStdinGoroutineAndAfterFunc(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "send"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			e, envd := envdFor(t, stream)
			parentCtx, parentCancel := context.WithCancel(context.Background())
			defer parentCancel()

			c, err := e.Start(parentCtx, "echo done")
			if err != nil {
				t.Fatal(err)
			}
			p := c.(*proc)
			out, err := io.ReadAll(p.Stdout())
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if strings.TrimSpace(string(out)) != "done" {
				t.Fatalf("stdout = %q, want done", out)
			}
			// Wait without calling Stdin().Close() or Kill().
			if err := p.Wait(); err != nil {
				t.Fatalf("Wait: %v", err)
			}
			select {
			case <-p.inDone:
			default:
				t.Fatal("stdin writer goroutine still running after proc.Wait")
			}
			// stopAfter must already have been unregistered so cancelling
			// parentCtx does not invoke p.Kill / SendSignal.
			p.mu.Lock()
			sa := p.stopAfter
			p.mu.Unlock()
			if sa != nil {
				t.Fatal("context.AfterFunc callback was still retained after proc.Wait")
			}
			parentCancel()
			time.Sleep(30 * time.Millisecond)
			envd.mu.Lock()
			sigs := append([]string(nil), envd.sigs...)
			envd.mu.Unlock()
			if len(sigs) != 0 {
				t.Fatalf("cancelling parent context after normal exit sent signals: %v", sigs)
			}
		})
	}
}

func TestAPIDoAppliesDefaultDeadlineAndRespectsEarlierCallerDeadline(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(block)
		srv.Close()
	}()

	origTimeout := defaultAPITimeout
	defaultAPITimeout = 120 * time.Millisecond
	t.Cleanup(func() { defaultAPITimeout = origTimeout })

	a := &api{base: srv.URL, key: testKey, http: srv.Client()}

	start := time.Now()
	if _, err := a.templates(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("untimed templates err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("untimed templates waited %v despite defaultAPITimeout", elapsed)
	}

	// Earlier caller deadline takes precedence over defaultAPITimeout.
	defaultAPITimeout = 5 * time.Second
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := a.templates(cctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller-timed templates err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("caller-timed templates waited %v, want <= 1s", elapsed)
	}
}

func TestCaptureStderrRespectsExactHeadCap(t *testing.T) {
	p := &proc{}
	big := bytes.Repeat([]byte("x"), stderrHeadBytes*4)
	p.captureStderr(big)
	if got := len(p.Stderr()); got != stderrHeadBytes {
		t.Fatalf("Stderr head len = %d, want exact cap %d", got, stderrHeadBytes)
	}
	p.captureStderr([]byte("extra"))
	if got := len(p.Stderr()); got != stderrHeadBytes {
		t.Fatalf("Stderr head len after extra = %d, want %d", got, stderrHeadBytes)
	}
}

func TestRunBoundsStdoutAndTokenCommandWaitDelay(t *testing.T) {
	e, _ := envdFor(t, false)
	origMax := provider.MaxOutputBytes
	provider.MaxOutputBytes = 64
	t.Cleanup(func() { provider.MaxOutputBytes = origMax })

	out, err := e.Run(context.Background(), "printf '%0256d' 0", nil)
	if !errors.Is(err, provider.ErrOutputLimit) {
		t.Fatalf("Envd.Run overflow err = %v, want ErrOutputLimit", err)
	}
	if len(out) > 64 {
		t.Fatalf("Envd.Run overflow captured %d bytes, want <= 64", len(out))
	}

	if runtime.GOOS == "windows" {
		return
	}
	// Token command output cap.
	_, err = runTokenCommand(context.Background(), "head -c 70000 /dev/zero | tr '\\0' 'a'")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "token_command" {
		t.Fatalf("runTokenCommand overflow err = %#v, want token_command UserError", err)
	}

	// Token command WaitDelay on cancelled command with grandchild holding pipes.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = runTokenCommand(ctx, "(sleep 10) & sleep 10")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected cancelled runTokenCommand to fail")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("runTokenCommand blocked %v on grandchild holding pipes open", elapsed)
	}
}

func TestRunKillsSilentProcessAfterOutputLimit(t *testing.T) {
	e, envd := envdFor(t, false)
	origMax := provider.MaxOutputBytes
	provider.MaxOutputBytes = 64
	t.Cleanup(func() { provider.MaxOutputBytes = origMax })

	// Emit exactly limit+1 bytes and then stay silent without exiting: Run
	// must kill the remote process before Wait instead of hanging for 30s.
	start := time.Now()
	out, err := e.Run(context.Background(), "printf '%065d' 0; sleep 30", nil)
	elapsed := time.Since(start)
	if !errors.Is(err, provider.ErrOutputLimit) {
		t.Fatalf("Envd.Run err = %v, want ErrOutputLimit", err)
	}
	if len(out) != 64 {
		t.Fatalf("Envd.Run captured %d bytes, want 64", len(out))
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Envd.Run blocked %v after exceeding output cap", elapsed)
	}
	if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
		t.Fatalf("signals = %v, want one SIGNAL_SIGKILL", sigs)
	}
}

func TestBuildHintGrammar(t *testing.T) {
	h := BuildHint("demo")
	if !strings.HasPrefix(h, "Build ") || !strings.HasSuffix(h, ".") {
		t.Fatalf("BuildHint(%q) = %q, want capitalised sentence ending with full stop", "demo", h)
	}
}

func TestSendSignalRetriesTransientErrorAndSurfacesPersistentFailure(t *testing.T) {
	origDelay := signalRetryDelay
	signalRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { signalRetryDelay = origDelay })

	t.Run("transient 503 retries and succeeds", func(t *testing.T) {
		e, envd := envdFor(t, false)
		var sigCalls atomic.Int32
		baseRT := http.DefaultTransport
		e.HTTP = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/SendSignal") && sigCalls.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{"Content-Type": {"text/plain"}},
					Body:       io.NopCloser(strings.NewReader("edge temporarily unavailable\n")),
				}, nil
			}
			return baseRT.RoundTrip(req)
		})}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(80*time.Millisecond, cancel)
		_, err := e.Run(ctx, "sleep 30", nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v, want context.Canceled", err)
		}
		if strings.Contains(err.Error(), "could not confirm remote process stopped") {
			t.Fatalf("transient SendSignal failure should have been cleared by retry: %v", err)
		}
		if got := sigCalls.Load(); got != 2 {
			t.Fatalf("SendSignal HTTP attempts = %d, want 2", got)
		}
		if sigs := signals(envd); len(sigs) != 1 || sigs[0] != "SIGNAL_SIGKILL" {
			t.Fatalf("envd received signals = %v, want 1 SIGNAL_SIGKILL", sigs)
		}
	})

	t.Run("persistent 503 surfaces unconfirmed termination", func(t *testing.T) {
		var sigCalls atomic.Int32
		started := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/Start"):
				_, _, _ = readEnvelope(r.Body)
				w.Header().Set("Content-Type", contentStream)
				w.WriteHeader(http.StatusOK)
				msg, _ := json.Marshal(map[string]any{"event": map[string]any{"start": map[string]any{"pid": 77}}})
				_ = writeEnvelope(w, 0, msg)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case started <- struct{}{}:
				default:
				}
				<-r.Context().Done()
			case strings.HasSuffix(r.URL.Path, "/SendSignal"):
				sigCalls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("upstream down\n"))
			default:
				_, _ = w.Write([]byte("{}"))
			}
		}))
		defer func() {
			srv.CloseClientConnections()
			srv.Close()
		}()
		e := &Envd{URL: srv.URL, HTTP: srv.Client(), SandboxID: "sb-sigfail"}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-started
			cancel()
		}()
		_, err := e.Run(ctx, "sleep 30", nil)
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v, want context.Canceled", err)
		}
		if !strings.Contains(err.Error(), "could not confirm remote process stopped") || !strings.Contains(err.Error(), "503") {
			t.Fatalf("Run err = %v, want surfaced SendSignal 503 failure", err)
		}
		if got := sigCalls.Load(); got < 2 {
			t.Fatalf("SendSignal attempts = %d, want >= 2", got)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestEnvdStartBoundsStalledHeadersAndStartEvent(t *testing.T) {
	origTimeout := defaultStartTimeout
	defaultStartTimeout = 120 * time.Millisecond
	t.Cleanup(func() { defaultStartTimeout = origTimeout })

	t.Run("stalled before headers", func(t *testing.T) {
		block := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SendSignal") {
				_, _ = w.Write([]byte("{}"))
				return
			}
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(block)
			srv.CloseClientConnections()
			srv.Close()
		}()
		e := &Envd{URL: srv.URL, HTTP: srv.Client(), SandboxID: "sb-hdr"}
		start := time.Now()
		_, err := e.Start(context.Background(), "echo hi")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Start on stalled headers err = %v, want DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Start on stalled headers waited %v", elapsed)
		}
	})

	t.Run("stalled before StartEvent", func(t *testing.T) {
		var sigByTag atomic.Bool
		block := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/SendSignal") {
				var sr signalRequest
				if json.NewDecoder(r.Body).Decode(&sr) == nil && sr.Process.Tag != "" {
					sigByTag.Store(true)
				}
				_, _ = w.Write([]byte("{}"))
				return
			}
			_, _, _ = readEnvelope(r.Body)
			w.Header().Set("Content-Type", contentStream)
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(block)
			srv.CloseClientConnections()
			srv.Close()
		}()
		e := &Envd{URL: srv.URL, HTTP: srv.Client(), SandboxID: "sb-ev"}
		start := time.Now()
		_, err := e.Start(context.Background(), "echo hi")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Start on stalled StartEvent err = %v, want DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Start on stalled StartEvent waited %v", elapsed)
		}
		if !sigByTag.Load() {
			t.Fatal("expected SendSignal by tag after StartEvent timeout")
		}
	})

	t.Run("stalled non-200 error body", func(t *testing.T) {
		block := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(block)
			srv.CloseClientConnections()
			srv.Close()
		}()
		e := &Envd{URL: srv.URL, HTTP: srv.Client(), SandboxID: "sb-errbody"}
		_, err := e.Start(context.Background(), "echo hi")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Start on stalled non-200 error body err = %v, want DeadlineExceeded", err)
		}
	})

	t.Run("startup timer cleared after StartEvent", func(t *testing.T) {
		e, _ := envdFor(t, false)
		out, err := e.Run(context.Background(), "sleep 0.25; printf ok", nil)
		if err != nil || string(out) != "ok" {
			t.Fatalf("long-running command after StartEvent = (%q, %v), want (ok, nil)", out, err)
		}
	})
}

func TestTokenCommandDelegatesToClientSecretFromCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	// Context-carried stdin is used instead of os.Stdin when input is allowed.
	ctx := client.WithStreams(context.Background(), client.Streams{
		In:  strings.NewReader("from-context-stdin\n"),
		Out: io.Discard,
		Err: io.Discard,
	})
	tok, err := runTokenCommand(ctx, "cat")
	if err != nil || tok != "from-context-stdin" {
		t.Fatalf("runTokenCommand with context stdin = (%q, %v), want (from-context-stdin, nil)", tok, err)
	}
	// WithoutInput suppresses context stdin so the command receives empty input.
	if _, err := runTokenCommand(client.WithoutInput(ctx), "cat"); err == nil {
		t.Fatal("runTokenCommand with WithoutInput unexpectedly read stdin")
	}
	// Multiline output is rejected.
	_, err = runTokenCommand(context.Background(), "printf 'line1\\nline2\\n'")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "token_command" {
		t.Fatalf("multiline runTokenCommand err = %#v, want token_command UserError", err)
	}
}
