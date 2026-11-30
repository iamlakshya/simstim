package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type failWriteConn struct {
	net.Conn
	err error
}

func (c *failWriteConn) Write([]byte) (int, error) {
	return 0, c.err
}

func TestHandleTransparentAuditsReplayWriteFailure(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s-trans-replay",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"splice.example"},
			Unknown: UnknownDeny,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	addrs, err := NewAddressPolicy()
	if err != nil {
		t.Fatalf("NewAddressPolicy: %v", err)
	}
	writeErr := errors.New("upstream reset on replay")
	dialer := NewSafeDialer(addrs, eng)
	dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.30")}
	dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return &failWriteConn{Conn: a, err: writeErr}, nil
	}

	var (
		mu     sync.Mutex
		audits []AuditEvent
	)
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  addrs,
		Dialer: dialer,
		Audit: func(ev AuditEvent) {
			mu.Lock()
			audits = append(audits, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparent(context.Background(), server, "splice.example", 443)
	}()

	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	tlsClient := tls.Client(client, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         "splice.example",
		InsecureSkipVerify: true,
	})
	_ = tlsClient.Handshake()
	_ = client.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleTransparent did not return after replay write failure")
	}

	mu.Lock()
	defer mu.Unlock()
	for _, ev := range audits {
		if ev.Host == "splice.example" && ev.Port == 443 && ev.Status == http.StatusBadGateway && ev.Decision == "error" && strings.Contains(ev.Why, writeErr.Error()) {
			return
		}
	}
	t.Fatalf("expected 502 error audit for replay write failure, got %+v", audits)
}
