package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
)

func TestHoldTransparentCap3sPort443CA403AndNon443Code2(t *testing.T) {
	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "20s"
ask_open = "5m"
`
	cfg, err := ParsePolicy([]byte(toml))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Verify transparent cap records 3s even when network.hold is 20s.
	clk := &recordingClock{}
	hmCap := NewHoldManager(eng, HoldOptions{Clock: clk})
	ctxCap, cancelCap := context.WithCancel(context.Background())
	doneCap := make(chan HoldResult, 1)
	go func() {
		doneCap <- hmCap.Wait(ctxCap, "cap-check.example", 443, true)
	}()
	waitForSingleHold(t, hmCap)
	cancelCap()
	<-doneCap
	hmCap.Close()

	clk.mu.Lock()
	var saw3s bool
	for _, d := range clk.durations {
		if d == api.MaxTransparentHoldDur {
			saw3s = true
		}
	}
	clk.mu.Unlock()
	if !saw3s {
		t.Fatalf("transparent Wait with hold=20s did not schedule 3s timer; saw %v", clk.durations)
	}

	// Tighten wait in the live transparent round-trip test.
	setTestHoldTimeout(eng, 100*time.Millisecond)
	srv, err := NewServer(ServerOptions{Engine: eng, SNITimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Pair of link sessions so HandleTransparent operates on real *link.Stream.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	guestLink := link.New(c1, link.Guest, link.Options{})
	supLink := link.New(c2, link.Supervisor, link.Options{})
	defer func() { _ = guestLink.Close(); _ = supLink.Close() }()

	go func() {
		for {
			st, err := supLink.Accept(context.Background())
			if err != nil {
				return
			}
			var hdr StreamHeader
			_ = st.Header(&hdr)
			go srv.HandleTransparent(context.Background(), st, hdr.Host, hdr.Port)
		}
	}()

	// 1. Port 443 timeout completes TLS with SessionCA leaf and answers HTTP with 403.
	st443, err := guestLink.Open(context.Background(), link.KindEgress, StreamHeader{Via: "transparent", Host: "trans443.example", Port: 443})
	if err != nil {
		t.Fatalf("open 443 stream: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(srv.CA.CertPEM())) {
		t.Fatal("failed to load SessionCA cert")
	}
	tlsConn := tls.Client(st443, &tls.Config{
		ServerName: "trans443.example",
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("transparent 443 TLS handshake with SessionCA failed: %v", err)
	}
	if _, err := io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: trans443.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write HTTP over transparent 443: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read 403 over transparent 443: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "waits for an answer in devbox/auth-fix") {
		t.Fatalf("transparent 443 response: status=%d body=%q", resp.StatusCode, string(b))
	}

	// 2. Non-443 port timeout closes stream with code 2 (link.ErrRefused).
	stOther, err := guestLink.Open(context.Background(), link.KindEgress, StreamHeader{Via: "transparent", Host: "trans2222.example", Port: 2222})
	if err != nil {
		t.Fatalf("open 2222 stream: %v", err)
	}
	_ = stOther.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	_, rerr := stOther.Read(buf)
	if !errors.Is(rerr, link.ErrRefused) {
		t.Fatalf("transparent non-443 read err = %v, want link.ErrRefused (code 2)", rerr)
	}
	_ = stOther.Close()
}

type countingConn struct {
	net.Conn
	readBytes atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.readBytes.Add(int64(n))
	return n, err
}

func TestServeTransparent403RejectsOversizedHead(t *testing.T) {
	cfg, err := ParsePolicy([]byte(`
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng, SNITimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(srv.CA.CertPEM())) {
		t.Fatal("failed to load SessionCA cert")
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	dl := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(dl)
	_ = c2.SetDeadline(dl)

	counted := &countingConn{Conn: c2}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		srv.serveTransparent403(context.Background(), counted, "oversized.example", "denied")
	}()

	tlsClient := tls.Client(c1, &tls.Config{
		ServerName: "oversized.example",
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}

	oversized := "GET / HTTP/1.1\r\nHost: oversized.example\r\nX-Pad: " +
		strings.Repeat("a", 256<<10) + "\r\n\r\n"
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = io.WriteString(tlsClient, oversized)
	}()

	respBytes, _ := io.ReadAll(tlsClient)
	_ = tlsClient.Close()
	<-serverDone
	<-writeDone

	if bytes.Contains(respBytes, []byte("403")) {
		t.Fatalf("oversized header got 403 response %q; want rejection before reading past MaxHTTP1HeadBytes", string(respBytes))
	}
	if got := counted.readBytes.Load(); got > 128<<10 {
		t.Fatalf("serveTransparent403 read %d wire bytes for 256 KiB header, want bounded by MaxHTTP1HeadBytes (%d)", got, MaxHTTP1HeadBytes)
	}
}

func TestWaitHoldForDecoyHTTPClientGoneAuditsZeroStatus(t *testing.T) {
	cfg, err := ParsePolicy([]byte(`
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var (
		mu     sync.Mutex
		events []AuditEvent
	)
	srv, err := NewServer(ServerOptions{
		Engine:     eng,
		SNITimeout: 2 * time.Second,
		Audit: func(ev AuditEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, ok := srv.waitHoldForDecoyHTTP(ctx, "sts.amazonaws.com", 443, http.MethodPost, "/", true)
		if ok {
			t.Errorf("waitHoldForDecoyHTTP succeeded after cancel, want false")
		}
	}()
	waitForSingleHold(t, srv.Holds)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("got %d audit events (%+v), want 1", len(events), events)
	}
	ev := events[0]
	if ev.Status != 0 || ev.Why != "client disconnected during hold" || ev.Decision != "hold" {
		t.Fatalf("audit event = %+v, want Status=0 Decision=hold Why=%q", ev, "client disconnected during hold")
	}
}
