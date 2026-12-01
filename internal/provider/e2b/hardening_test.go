package e2b

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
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
