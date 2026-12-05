package egress

import (
	"context"
	"io"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInterceptHandlerGateCloseRacesWithEnter(t *testing.T) {
	t.Parallel()

	for range 200 {
		var gate interceptHandlerGate
		var active atomic.Int32
		start := make(chan struct{})
		var callers sync.WaitGroup

		for range 16 {
			callers.Add(1)
			go func() {
				defer callers.Done()
				<-start
				if !gate.enter() {
					return
				}
				active.Add(1)
				runtime.Gosched()
				active.Add(-1)
				gate.leave()
			}()
		}

		close(start)
		gate.closeAndWait()
		if got := active.Load(); got != 0 {
			t.Fatalf("active handlers after closeAndWait = %d, want 0", got)
		}
		if gate.enter() {
			t.Fatal("enter() succeeded after closeAndWait()")
		}
		callers.Wait()
	}
}

func TestServeInterceptTLSAbruptCancelWhileRequestsArrive(t *testing.T) {
	t.Parallel()

	for range 10 {
		h := newInterceptHarness(t, Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetBalanced},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}, true)
		cl := h.client(t, true)

		// Establish one multiplexed HTTP/2 TLS intercept tunnel first.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://registry.npmjs.org/init", nil)
		if err != nil {
			cancel()
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := cl.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("initial intercepted request: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		// Fire a burst of concurrent HTTP/2 streams on the same connection while
		// abruptly cancelling connCtx via a live Deny on the host.
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r, rerr := http.NewRequestWithContext(ctx, http.MethodGet, "https://registry.npmjs.org/pkg", nil)
				if rerr != nil {
					return
				}
				rp, derr := cl.Do(r)
				if derr == nil && rp != nil {
					_, _ = io.Copy(io.Discard, rp.Body)
					_ = rp.Body.Close()
				}
			}()
		}
		close(start)
		if err := h.egressSrv.ReloadPolicy(Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}); err != nil {
			cancel()
			t.Fatalf("ReloadPolicy: %v", err)
		}
		wg.Wait()
		cancel()
	}
}
