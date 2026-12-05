package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func buildLargeGzippedFeed(t *testing.T, targetCompressedBytes int, extra api.FeedRecord) []byte {
	t.Helper()
	// Use deterministic xorshift64* package names so gzip cannot compress the
	// JSON below the 4 MiB proto.MaxFrame threshold (base64 expands by ~1.333x).
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(gw, `{"source":"test","records":[`); err != nil {
		t.Fatal(err)
	}
	firstRec, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Write(firstRec); err != nil {
		t.Fatal(err)
	}
	state := uint64(0x9e3779b97f4a7c15)
	nextU64 := func() uint64 {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		return state * 0x2545f4914f6cdd1d
	}
	for i := 0; buf.Len() < targetCompressedBytes; i++ {
		if _, err := fmt.Fprintf(gw, `,{"id":"MAL-2026-%d","ecosystem":"npm","package":"p-%016x%016x%016x","versions":["1.0.0"]}`, i+1, nextU64(), nextU64(), nextU64()); err != nil {
			t.Fatal(err)
		}
		if i%4096 == 4095 {
			if err := gw.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := io.WriteString(gw, `]}`); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runEgressStreamRequest(t *testing.T, cl *Client, targetHost, rawPath string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := cl.OpenEgress(ctx, StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatalf("OpenEgress: %v", err)
	}
	defer func() { _ = st.Close() }()
	_ = st.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := fmt.Fprintf(st, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", targetHost, targetHost); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(st)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", cResp.StatusCode)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(cl.CACertPEM())) {
		t.Fatal("failed to parse egress CA PEM")
	}
	tlsConn := tls.Client(st, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: targetHost,
		RootCAs:    caPool,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer func() { _ = tlsConn.Close() }()

	if _, err := fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: npm/11.0.0\r\nConnection: close\r\n\r\n", rawPath, targetHost); err != nil {
		t.Fatalf("write GET: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read GET response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body))
}

func TestEgressLargeHostFeedOverChunkedCtlAndCorruptFallback(t *testing.T) {
	// >3.5 MiB gzipped feed encodes to >4.7 MiB in JSON base64, exceeding
	// proto.MaxFrame (4 MiB) if sent inside a single init frame.
	largeFeed := buildLargeGzippedFeed(t, (3<<20)+(600<<10), api.FeedRecord{
		ID:        "MAL-2026-99999",
		Ecosystem: "npm",
		Package:   "evil-huge-feed",
		Versions:  []string{"9.9.9"},
	})
	if len(largeFeed) <= (3<<20)+(500<<10) {
		t.Fatalf("largeFeed len = %d, want > 3.5 MiB", len(largeFeed))
	}

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "https://")

	startPair := func(t *testing.T, feed []byte) *Client {
		t.Helper()
		supConn, egConn := net.Pipe()
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatal(err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Resolver: interceptTestResolver{addr: netip.MustParseAddr("198.51.100.10")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, upAddr)
			},
		}
		egCtx, egCancel := context.WithCancel(context.Background())
		egDone := make(chan error, 1)
		go func() {
			egDone <- RunOnConn(egCtx, "feedtest", egConn, &ServerOptions{
				Addrs:       ap,
				Dialer:      sd,
				UpstreamTLS: up.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
				SNITimeout:  2 * time.Second,
			})
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cl, err := NewClient(ctx, supConn, StartArgs{
			Session:    "devbox/feedtest",
			SessionID:  "feedtest",
			PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nmin_release_age = \"0d\"\n",
			FeedData:   feed,
		}, nil)
		if err != nil {
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() {
			_ = cl.Close()
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
		})
		return cl
	}

	// 1. Large (>3.5 MiB gzipped) host feed streams in chunks and enforces gate:feed.
	clLarge := startPair(t, largeFeed)
	code, body := runEgressStreamRequest(t, clLarge, "registry.npmjs.org", "/evil-huge-feed/-/evil-huge-feed-9.9.9.tgz")
	if code != http.StatusForbidden || !strings.Contains(body, "MAL-2026-99999") {
		t.Fatalf("large feed download = %d %q, want 403 MAL-2026-99999", code, body)
	}

	// 2. Corrupt host feed bytes fall back cleanly to the built-in feed (no startup brick).
	clCorrupt := startPair(t, []byte("not-a-valid-gzip-or-json-feed"))
	code, body = runEgressStreamRequest(t, clCorrupt, "registry.npmjs.org", "/ytreader/-/ytreader-103.99.99.tgz")
	if code != http.StatusForbidden || !strings.Contains(body, "MAL-2023-1003") {
		t.Fatalf("corrupt feed fallback = %d %q, want 403 built-in MAL-2023-1003", code, body)
	}
}
