package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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

func TestTransparentFlowWithSyntheticDNS(t *testing.T) {
	tlsSrv, pool := selfSignedTLSServer(t, "spliced.example")
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{"spliced.example": {fakePub}}}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, tlsSrv.Listener.Addr().String())
	}

	cli, _ := startInMemoryEgress(t, StartArgs{
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"spliced.example\"]\n",
		DNSMode:    DNSModeSynthetic,
	}, res, dial, nil)

	// Resolve spliced.example over a KindDNS stream to get its synthetic IP.
	dnsStream, err := cli.OpenDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	q := buildTestDNSQuery(t, 42, "spliced.example.", 1 /* TypeA */)
	hdr := []byte{byte(len(q) >> 8), byte(len(q))}
	_, _ = dnsStream.Write(hdr)
	_, _ = dnsStream.Write(q)
	_ = dnsStream.CloseWrite()
	var rlen [2]byte
	if _, err := io.ReadFull(dnsStream, rlen[:]); err != nil {
		t.Fatal(err)
	}
	rawResp := make([]byte, int(rlen[0])<<8|int(rlen[1]))
	if _, err := io.ReadFull(dnsStream, rawResp); err != nil {
		t.Fatal(err)
	}
	_ = dnsStream.Close()
	_, ans := parseDNSResponse(t, rawResp)
	if len(ans) != 1 {
		t.Fatalf("synthetic DNS answers = %d, want 1", len(ans))
	}
	synthIP := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)

	// Open a transparent stream naming that synthetic IP and complete a real TLS GET.
	st, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "transparent", Host: synthIP.String(), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	tlsConn := tls.Client(st, &tls.Config{ServerName: "spliced.example", RootCAs: pool})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("transparent TLS handshake: %v", err)
	}
	_, _ = io.WriteString(tlsConn, "GET /synth HTTP/1.1\r\nHost: spliced.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read transparent HTTP response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "ok:/synth" {
		t.Errorf("transparent response = %q, want ok:/synth", b)
	}
}
