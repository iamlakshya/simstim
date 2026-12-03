package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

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
