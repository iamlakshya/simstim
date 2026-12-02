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
