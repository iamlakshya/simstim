package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
)

type trackCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackCloseConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *trackCloseConn) LocalAddr() net.Addr              { return listenerAddr("local") }
func (c *trackCloseConn) RemoteAddr() net.Addr             { return listenerAddr("remote") }
func (c *trackCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *trackCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *trackCloseConn) SetWriteDeadline(time.Time) error { return nil }
func (c *trackCloseConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *trackCloseConn) Write([]byte) (int, error)        { return 0, net.ErrClosed }

func TestStreamListenerCloseDoesNotLeakConcurrentEnqueues(t *testing.T) {
	for iter := range 100 {
		l := newStreamListener("race-test")

		const workers = 8
		const perWorker = 8
		type outcome struct {
			conn *trackCloseConn
			err  error
		}
		results := make(chan outcome, workers*perWorker)

		var wg sync.WaitGroup
		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range perWorker {
					c := &trackCloseConn{}
					err := l.Enqueue(c)
					results <- outcome{conn: c, err: err}
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = l.Close()
		}()

		close(start)
		wg.Wait()
		close(results)

		for r := range results {
			if r.err == nil && !r.conn.closed.Load() {
				t.Fatalf("iter %d: enqueued connection was neither accepted nor closed after Close()", iter)
			}
		}
		if got := len(l.conns); got != 0 {
			t.Fatalf("iter %d: %d connections still stranded in closed listener channel", iter, got)
		}

		// Subsequent Enqueue and Accept on a closed listener must always return net.ErrClosed.
		for range 16 {
			c := &trackCloseConn{}
			if err := l.Enqueue(c); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("iter %d: post-Close Enqueue = %v, want net.ErrClosed", iter, err)
			}
			if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("iter %d: post-Close Accept = %v, want net.ErrClosed", iter, err)
			}
		}
	}
}

func TestStreamListenerCloseUnblocksFullEnqueue(t *testing.T) {
	l := newStreamListener("full-test")
	queued := make([]*trackCloseConn, 0, streamListenerBuffer)
	for range streamListenerBuffer {
		c := &trackCloseConn{}
		if err := l.Enqueue(c); err != nil {
			t.Fatalf("fill Enqueue: %v", err)
		}
		queued = append(queued, c)
	}

	overflow := &trackCloseConn{}
	errCh := make(chan error, 1)
	go func() {
		errCh <- l.Enqueue(overflow)
	}()

	time.Sleep(10 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Enqueue returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close deadlocked with full Enqueue")
	}
	for i, c := range queued {
		if !c.closed.Load() {
			t.Fatalf("queued conn %d was not closed by Close()", i)
		}
	}
}

func TestSpliceTunnelPolicyEvictionDoesNotChargeReplayAndWrites403AndAudits(t *testing.T) {
	t.Run("connect_non_443_writes_403_hint_and_audits", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s/splice-evict",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Allow: []string{"tunnel.example:8443"}},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		dialer := NewSafeDialer(nil, eng)
		dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
			// Concurrent policy deny arrives right before registerFlow runs.
			if err := eng.Deny("tunnel.example"); err != nil {
				t.Errorf("Deny: %v", err)
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		srv, err := NewServer(ServerOptions{
			Engine: eng,
			Dialer: dialer,
			Audit: func(ev AuditEvent) {
				auditMu.Lock()
				events = append(events, ev)
				auditMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)

		clientSide, serverSide := net.Pipe()
		defer func() { _ = clientSide.Close() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = serverSide.Close() }()
			dec := Decision{Action: ActionAllow, Mode: ModeSplice, Rule: "allow:tunnel.example:8443"}
			srv.runSpliceTunnel(context.Background(), serverSide, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "tunnel.example", 8443, http.MethodConnect, dec, nil, true)
		}()

		respBytes, err := io.ReadAll(clientSide)
		if err != nil {
			t.Fatalf("ReadAll clientSide: %v", err)
		}
		<-done
		resp := string(respBytes)
		if !strings.HasPrefix(resp, "HTTP/1.1 403 Forbidden") || !strings.Contains(resp, "Try:") {
			t.Fatalf("client response = %q, want HTTP/1.1 403 Forbidden with Try: hint", resp)
		}
		auditMu.Lock()
		defer auditMu.Unlock()
		if len(events) != 1 || events[0].Decision != string(ActionDeny) || events[0].Status != http.StatusForbidden {
			t.Fatalf("audit events = %+v, want 1 403 deny event", events)
		}
	})

	t.Run("transparent_eviction_does_not_charge_replay_and_audits", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s/splice-replay",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{
				Allow:        []string{"tls.example:443"},
				UploadBudget: "1MiB",
			},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		dialer := NewSafeDialer(nil, eng)
		dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
			if err := eng.Deny("tls.example"); err != nil {
				t.Errorf("Deny: %v", err)
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		srv, err := NewServer(ServerOptions{
			Engine: eng,
			Dialer: dialer,
			Audit: func(ev AuditEvent) {
				auditMu.Lock()
				events = append(events, ev)
				auditMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)

		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close() }()
		replay := []byte("client-hello-replay-bytes")
		dec := Decision{Action: ActionAllow, Mode: ModeSplice, Rule: "allow:tls.example:443"}
		srv.runSpliceTunnel(context.Background(), c2, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "tls.example", 443, "", dec, replay, false)
		_ = c2.Close()

		_, used, _, _ := srv.UploadBudget.Remaining("tls.example")
		if used != 0 {
			t.Fatalf("UploadBudget charged %d replay bytes on rejected flow, want 0", used)
		}
		auditMu.Lock()
		defer auditMu.Unlock()
		if len(events) != 1 || events[0].Decision != string(ActionDeny) || events[0].Status != http.StatusForbidden {
			t.Fatalf("audit events = %+v, want 1 403 deny event", events)
		}
	})

	t.Run("transfer_error_audits_502_error_and_unblocks_peer", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s/splice-err",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Allow: []string{"err.example:443"}},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		readErr := errors.New("read tcp: connection reset by peer")
		dialer := NewSafeDialer(nil, eng)
		dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
			return &failingSpliceConn{readErr: readErr}, nil
		}
		srv, err := NewServer(ServerOptions{
			Engine: eng,
			Dialer: dialer,
			Audit: func(ev AuditEvent) {
				auditMu.Lock()
				events = append(events, ev)
				auditMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)

		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close() }()
		dec := Decision{Action: ActionAllow, Mode: ModeSplice, Rule: "allow:err.example:443"}
		srv.runSpliceTunnel(context.Background(), c2, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "err.example", 443, http.MethodConnect, dec, nil, false)
		_ = c2.Close()

		auditMu.Lock()
		defer auditMu.Unlock()
		if len(events) != 1 || events[0].Status != http.StatusBadGateway || events[0].Decision != "error" || !strings.Contains(events[0].Why, readErr.Error()) {
			t.Fatalf("audit events = %+v, want 502 error containing %q", events, readErr.Error())
		}
	})

	t.Run("guest_link_refused_audits_502_error", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s/splice-refused",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Allow: []string{"refused.example:443"}},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		upClient, upServer := net.Pipe()
		defer func() { _ = upServer.Close() }()
		dialer := NewSafeDialer(nil, eng)
		dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
			return upClient, nil
		}
		srv, err := NewServer(ServerOptions{
			Engine: eng,
			Dialer: dialer,
			Audit: func(ev AuditEvent) {
				auditMu.Lock()
				events = append(events, ev)
				auditMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)

		supPipe, egPipe := net.Pipe()
		supSess := link.New(supPipe, link.Supervisor, link.Options{Opener: EgressOpener()})
		egSess := link.New(egPipe, link.Guest, link.Options{Opener: EgressOpener()})
		t.Cleanup(func() {
			_ = supSess.Close()
			_ = egSess.Close()
		})

		acceptCh := make(chan *link.Stream, 1)
		go func() {
			st, aerr := egSess.Accept(context.Background())
			if aerr == nil {
				acceptCh <- st
			}
		}()
		guestSt, err := supSess.Open(context.Background(), link.KindEgress, StreamHeader{Via: "explicit"})
		if err != nil {
			t.Fatalf("Open egress stream: %v", err)
		}
		egressSt := <-acceptCh

		done := make(chan struct{})
		dec := Decision{Action: ActionAllow, Mode: ModeSplice, Rule: "allow:refused.example:443"}
		go func() {
			defer close(done)
			srv.runSpliceTunnel(context.Background(), egressSt, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, "refused.example", 443, http.MethodConnect, dec, nil, false)
		}()

		// Resetting the guest link stream with CloseRefused must be preserved
		// as a transfer error (HTTP 502), never masked as HTTP 200 allow.
		if err := guestSt.CloseRefused(); err != nil {
			t.Fatalf("CloseRefused: %v", err)
		}
		<-done

		auditMu.Lock()
		defer auditMu.Unlock()
		if len(events) != 1 || events[0].Status != http.StatusBadGateway || events[0].Decision != "error" || !strings.Contains(events[0].Why, link.ErrRefused.Error()) {
			t.Fatalf("audit events = %+v, want 502 error containing %q", events, link.ErrRefused.Error())
		}
	})
}

type failingSpliceConn struct {
	net.Conn
	readErr error
	closed  atomic.Bool
}

func (f *failingSpliceConn) Read([]byte) (int, error)    { return 0, f.readErr }
func (f *failingSpliceConn) Write(p []byte) (int, error) { return len(p), nil }
func (f *failingSpliceConn) Close() error {
	f.closed.Store(true)
	return nil
}
