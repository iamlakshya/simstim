package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestValidateRawHTTP1HeadSmuggling(t *testing.T) {
	validCases := []struct {
		name string
		raw  string
	}{
		{"simple GET", "GET /lodash HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n"},
		{"POST with Content-Length", "POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\n"},
		{"POST chunked", "POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"HTTP/1.0 no host", "GET /status HTTP/1.0\r\n\r\n"},
		{"websocket upgrade", "GET /ws HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
	}
	for _, tc := range validCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			if _, err := ValidateRawHTTP1Head([]byte(tc.raw)); err != nil {
				t.Fatalf("ValidateRawHTTP1Head(%q) unexpected err: %v", tc.name, err)
			}
		})
	}

	smuggleCases := []struct {
		name string
		raw  string
	}{
		{"duplicate Host", "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"},
		{"missing Host HTTP/1.1", "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"},
		{"CL and TE chunked", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"TE chunked and CL", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"},
		{"multiple differing CL", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"},
		{"multiple identical CL", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"},
		{"negative CL", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: -1\r\n\r\n"},
		{"plus sign CL", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: +5\r\n\r\n"},
		{"comma CL", "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5, 5\r\n\r\n"},
		{"duplicate TE chunked", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"},
		{"gzip chunked TE", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"},
		{"obfuscated TE identity", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: identity\r\n\r\n"},
		{"TE with parameter", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked;q=1\r\n\r\n"},
		{"multiple TE headers", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"space before colon", "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding : chunked\r\n\r\n"},
		{"obsolete line folding", "GET / HTTP/1.1\r\nHost: a.example\r\nX-Test: a\r\n b\r\n\r\n"},
		{"bare LF", "GET / HTTP/1.1\nHost: a.example\n\n"},
		{"bare CR in value", "GET / HTTP/1.1\r\nHost: a.example\r\nX-Test: foo\rbar\r\n\r\n"},
		{"NUL in header value", "GET / HTTP/1.1\r\nHost: a.example\r\nX-Test: foo\x00bar\r\n\r\n"},
		{"nested CONNECT CVE-2026-56866", "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n"},
		{"bad HTTP version", "GET / HTTP/2.0\r\nHost: a.example\r\n\r\n"},
		{"extra space in request line", "GET  / HTTP/1.1\r\nHost: a.example\r\n\r\n"},
		{"oversized head", "GET / HTTP/1.1\r\nHost: a.example\r\nX-Big: " + strings.Repeat("a", MaxHTTP1HeadBytes) + "\r\n\r\n"},
	}
	for _, tc := range smuggleCases {
		t.Run("deny/"+tc.name, func(t *testing.T) {
			if _, err := ValidateRawHTTP1Head([]byte(tc.raw)); err == nil {
				t.Fatalf("ValidateRawHTTP1Head(%q) succeeded, want smuggling refusal", tc.name)
			}
		})
	}
}

func TestValidatingHTTP1ConnKeepAliveAndChunked(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	dl := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(dl)
	_ = c2.SetDeadline(dl)

	var rejected error
	vc := newValidatingHTTP1Conn(c2, func(err error) { rejected = err })

	stream := "GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n" +
		"POST /two HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n0\r\n\r\n" +
		"POST /smuggle HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"

	go func() {
		_, _ = io.WriteString(c1, stream)
		// Drain the 400 rejection response.
		_, _ = io.ReadAll(c1)
	}()

	got, _ := io.ReadAll(vc)
	if !bytes.Contains(got, []byte("GET /one")) || !bytes.Contains(got, []byte("hello")) {
		t.Fatalf("valid keep-alive requests were not forwarded cleanly: %q", got)
	}
	if bytes.Contains(got, []byte("/smuggle")) {
		t.Fatalf("smuggled 3rd request leaked through validatingHTTP1Conn: %q", got)
	}
	if !errors.Is(rejected, ErrRequestSmuggling) {
		t.Fatalf("rejected = %v, want ErrRequestSmuggling", rejected)
	}
}

func TestValidatingHTTP1ConnChunkSizeOverflowRejected(t *testing.T) {
	for _, sizeHex := range []string{"7fffffffffffffff", "7ffffffffffffffe"} {
		t.Run(sizeHex, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			dl := time.Now().Add(5 * time.Second)
			_ = c1.SetDeadline(dl)
			_ = c2.SetDeadline(dl)

			var rejected error
			vc := newValidatingHTTP1Conn(c2, func(err error) { rejected = err })

			stream := "POST /chunk HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
				sizeHex + "\r\nAAAA"

			respCh := make(chan string, 1)
			go func() {
				_, _ = io.WriteString(c1, stream)
				resp, _ := io.ReadAll(c1)
				respCh <- string(resp)
			}()

			_, readErr := io.ReadAll(vc)
			_ = c2.Close()
			if !errors.Is(readErr, ErrRequestSmuggling) {
				t.Fatalf("Read error = %v, want ErrRequestSmuggling", readErr)
			}
			if !errors.Is(rejected, ErrRequestSmuggling) {
				t.Fatalf("rejected = %v, want ErrRequestSmuggling", rejected)
			}
			// T0656 #8: chunked body errors happen after ServeHTTP owns c.Conn,
			// so validatingHTTP1Conn must not write a raw 400 behind net/http's back.
			if got := <-respCh; strings.Contains(got, "400 Bad Request") {
				t.Fatalf("validatingHTTP1Conn unexpectedly wrote raw 400 mid-request: %q", got)
			}
		})
	}
}

// Regression test for T0656 #8: when a handler denies a chunked request with
// 403 and net/http drains r.Body into an invalid chunk size, validatingHTTP1Conn
// must not inject a spurious second HTTP 400 response onto the connection.
func TestServeInterceptHTTPConnChunkedSmugglingNoSecondResponse(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s-chunk-own",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveInterceptHTTPConn(context.Background(), c2, interceptConnConfig{
			host:        "example.com",
			port:        443,
			idleTimeout: 5 * time.Second,
			handle: func(w http.ResponseWriter, _ *http.Request, _ context.CancelFunc) {
				http.Error(w, "denied by policy", http.StatusForbidden)
			},
		})
	}()

	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	req := "POST /denied HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nAAAA"
	if _, err := io.WriteString(c1, req); err != nil {
		t.Fatalf("write: %v", err)
	}
	rawResp, _ := io.ReadAll(c1)
	_ = c1.Close()
	<-done

	if !strings.Contains(string(rawResp), "403 Forbidden") {
		t.Fatalf("response = %q, want 403 Forbidden", rawResp)
	}
	if strings.Contains(string(rawResp), "400 Bad Request") {
		t.Fatalf("spurious second 400 Bad Request written after 403: %q", rawResp)
	}
}

func TestValidatingHTTP1ConnUpgradeHeaderDoesNotBypassSmugglingChecks(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	dl := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(dl)
	_ = c2.SetDeadline(dl)

	var rejected error
	vc := newValidatingHTTP1Conn(c2, func(err error) { rejected = err })

	// Request 1 carries an unconfirmed Upgrade header; Request 2 on the same
	// keep-alive connection attempts CL+TE smuggling and must still be refused.
	stream := "GET /pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nUpgrade: foo\r\n\r\n" +
		"POST /smuggle HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"

	go func() {
		_, _ = io.WriteString(c1, stream)
		_, _ = io.ReadAll(c1)
	}()

	got, _ := io.ReadAll(vc)
	if !bytes.Contains(got, []byte("GET /pkg")) {
		t.Fatalf("expected benign first request to pass, got %q", got)
	}
	if bytes.Contains(got, []byte("/smuggle")) {
		t.Fatalf("smuggled request after Upgrade header leaked through validatingHTTP1Conn: %q", got)
	}
	if !errors.Is(rejected, ErrRequestSmuggling) {
		t.Fatalf("rejected = %v, want ErrRequestSmuggling", rejected)
	}
}

// Regression test for Codex #6: a malformed pipelined second request read by
// net/http's connReader.backgroundRead while the first request's handler is
// still running must not write a raw 400 ahead of the first response or close
// the connection out from under the first handler.
func TestServeInterceptHTTPConnPipelinedMalformedSecondDoesNotCorruptFirst(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s-pipe-order",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	rejectedCh := make(chan error, 1)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveInterceptHTTPConn(context.Background(), c2, interceptConnConfig{
			host:        "example.com",
			port:        443,
			idleTimeout: 5 * time.Second,
			onReject: func(rerr error) {
				select {
				case rejectedCh <- rerr:
				default:
				}
			},
			handle: func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
				if r.URL.Path == "/first" {
					close(firstEntered)
					<-releaseFirst
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "first-ok")
					return
				}
				t.Errorf("unexpected handler invocation for path %q", r.URL.Path)
			},
		})
	}()

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	pipelined := "GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		"GET /second HTTP/1.1\r\nHost: example.com\r\nHost: evil.example\r\n\r\n"
	writeErr := make(chan error, 1)
	go func() {
		_, werr := io.WriteString(c1, pipelined)
		writeErr <- werr
	}()

	select {
	case <-firstEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("first handler did not start")
	}

	// Wait until net/http's backgroundRead has read and rejected the pipelined
	// malformed second request while the first handler is still blocked.
	select {
	case rerr := <-rejectedCh:
		if !errors.Is(rerr, ErrRequestSmuggling) {
			t.Fatalf("onReject = %v, want ErrRequestSmuggling", rerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for backgroundRead to reject pipelined second request")
	}

	close(releaseFirst)
	if werr := <-writeErr; werr != nil {
		t.Fatalf("write pipelined requests: %v", werr)
	}

	rawResp, _ := io.ReadAll(c1)
	_ = c1.Close()
	<-done

	respStr := string(rawResp)
	idx200 := strings.Index(respStr, "HTTP/1.1 200 OK")
	idxBody := strings.Index(respStr, "first-ok")
	idx400 := strings.Index(respStr, "HTTP/1.1 400 Bad Request")
	if idx200 < 0 || idxBody < 0 {
		t.Fatalf("first 200 OK response missing or corrupted:\n%s", respStr)
	}
	if idx400 < 0 || !strings.Contains(respStr, "duplicate Host header") {
		t.Fatalf("second 400 Bad Request response missing:\n%s", respStr)
	}
	if idx400 < idxBody {
		t.Fatalf("400 Bad Request was injected before first response completed:\n%s", respStr)
	}
}
