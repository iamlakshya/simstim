package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
)

type staticTestResolver []netip.Addr

func (r staticTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

type recordingClock struct {
	mu        sync.Mutex
	now       time.Time
	durations []time.Duration
}

func (c *recordingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		return time.Now()
	}
	return c.now
}

func (c *recordingClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	c.durations = append(c.durations, d)
	c.mu.Unlock()
	return time.AfterFunc(d, f).Stop
}

func newHoldTestServer(t *testing.T, policyTOML string, upstreamAddr string) (*Server, string) {
	t.Helper()
	cfg, err := ParsePolicy([]byte(policyTOML))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatalf("NewAddressPolicyWithHosts: %v", err)
	}
	sd := &SafeDialer{
		Addrs:    ap,
		Resolver: staticTestResolver{netip.MustParseAddr("93.184.216.34")},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
	}

	srv, err := NewServer(ServerOptions{
		Engine:     eng,
		Addrs:      ap,
		Dialer:     sd,
		SNITimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)
	return srv, strings.TrimPrefix(httpSrv.URL, "http://")
}

func doConnect(t *testing.T, proxyAddr, target string, timeout time.Duration) (status int, body string, conn net.Conn, err error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return 0, "", nil, err
	}
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = c.Close()
		return 0, "", nil, err
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(c, req); err != nil {
		_ = c.Close()
		return 0, "", nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()
		return 0, "", nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = c.Close()
		return resp.StatusCode, strings.TrimSpace(string(b)), nil, nil
	}
	return resp.StatusCode, "", c, nil
}

func waitForSingleHold(t *testing.T, hm *HoldManager) []api.HeldRequest {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := hm.Snapshot()
		if len(snap.Held) == 1 {
			return snap.Held
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := hm.Snapshot()
	t.Fatalf("timed out waiting for 1 held request; got %d (%+v)", len(snap.Held), snap.Held)
	return nil
}

func waitForWaiters(t *testing.T, hm *HoldManager, holdID string, want int) api.HeldRequest {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := hm.Snapshot()
		for _, h := range snap.Held {
			if h.ID == holdID && h.Waiting == want {
				return h
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := hm.Snapshot()
	t.Fatalf("timed out waiting for hold %s to have %d waiters; got %+v", holdID, want, snap.Held)
	return api.HeldRequest{}
}

func setTestHoldTimeout(eng *Engine, d time.Duration) {
	snap := eng.snap.Load()
	cp := *snap
	cp.holdTimeout = d
	eng.snap.Store(&cp)
}

func TestHoldExplicitConnectAndHTTPApprovedWithinHold(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	// 1. CONNECT flow waits, gets approved for session, and succeeds with no retry.
	type res struct {
		status int
		body   string
		err    error
	}
	ch := make(chan res, 1)
	go func() {
		status, body, conn, err := doConnect(t, proxyAddr, "unknown-connect.example:8443", 4*time.Second)
		if conn != nil {
			_, _ = io.WriteString(conn, "GET /hello HTTP/1.1\r\nHost: unknown-connect.example\r\nConnection: close\r\n\r\n")
			b, _ := io.ReadAll(conn)
			body = string(b)
			_ = conn.Close()
		}
		ch <- res{status: status, body: body, err: err}
	}()

	held := waitForSingleHold(t, srv.Holds)
	if held[0].Host != "unknown-connect.example" || held[0].Port != 8443 || held[0].Waiting != 1 {
		t.Fatalf("unexpected held request: %+v", held[0])
	}
	if err := srv.Holds.AnswerSession(held[0].ID); err != nil {
		t.Fatalf("AnswerSession: %v", err)
	}
	got := <-ch
	if got.err != nil || got.status != http.StatusOK || !strings.Contains(got.body, "ok:/hello") {
		t.Fatalf("CONNECT after approval: status=%d err=%v body=%q", got.status, got.err, got.body)
	}

	// 2. Plain HTTP absolute-form request waits, gets approved, and succeeds with no retry.
	httpCh := make(chan res, 1)
	go func() {
		pURL, _ := url.Parse("http://" + proxyAddr)
		client := &http.Client{
			Timeout:   4 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		}
		resp, err := client.Get("http://unknown-http.example/plain")
		if err != nil {
			httpCh <- res{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		httpCh <- res{status: resp.StatusCode, body: string(b)}
	}()

	held = waitForSingleHold(t, srv.Holds)
	if held[0].Host != "unknown-http.example" || held[0].Port != 80 {
		t.Fatalf("unexpected HTTP held request: %+v", held[0])
	}
	if err := srv.Holds.AnswerSession(held[0].ID); err != nil {
		t.Fatalf("AnswerSession HTTP: %v", err)
	}
	got = <-httpCh
	if got.err != nil || got.status != http.StatusOK || got.body != "ok:/plain" {
		t.Fatalf("HTTP after approval: status=%d err=%v body=%q", got.status, got.err, got.body)
	}
}

func TestHoldExplicitTimeoutStaysOpenAndRetryPasses(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("retry-ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "1s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)
	setTestHoldTimeout(srv.Engine, 120*time.Millisecond)

	status, body, conn, err := doConnect(t, proxyAddr, "slow-host.example:8443", 3*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil {
		t.Fatalf("doConnect: %v", err)
	}
	if status != http.StatusForbidden {
		t.Fatalf("timeout status = %d, want 403 (body=%q)", status, body)
	}
	wantBody := brand.Name + ": slow-host.example:8443 waits for an answer in devbox/auth-fix. Try: answer in the launcher (p), then run the command again"
	if body != wantBody {
		t.Fatalf("timeout body = %q, want %q", body, wantBody)
	}

	// Held request stays open with 0 waiters and its original deadline.
	held := waitForSingleHold(t, srv.Holds)
	if held[0].Waiting != 0 {
		t.Fatalf("held waiters after timeout = %d, want 0", held[0].Waiting)
	}
	if held[0].ExpiresAt.IsZero() {
		t.Fatal("original expiry was zero")
	}

	// Answering later clears the hold and lets the retry pass immediately.
	if err := srv.Holds.AnswerSession(held[0].ID); err != nil {
		t.Fatalf("AnswerSession: %v", err)
	}
	if snap := srv.Holds.Snapshot(); len(snap.Held) != 0 {
		t.Fatalf("held after answer = %+v, want empty", snap.Held)
	}
	status, _, conn, err = doConnect(t, proxyAddr, "slow-host.example:8443", 3*time.Second)
	if err != nil || status != http.StatusOK || conn == nil {
		t.Fatalf("retry after answer: status=%d err=%v", status, err)
	}
	_ = conn.Close()
}

func TestHoldCoalescingTenFlowsOnceAndEleventh(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	const n = 10
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, conn, err := doConnect(t, proxyAddr, "burst.example:8443", 4*time.Second)
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				statuses <- -1
				return
			}
			statuses <- st
		}()
	}

	held := waitForSingleHold(t, srv.Holds)
	h := waitForWaiters(t, srv.Holds, held[0].ID, n)
	if h.Host != "burst.example" || h.Port != 8443 {
		t.Fatalf("coalesced hold = %+v", h)
	}

	// o (once) lets all 10 waiting flows through.
	if err := srv.Holds.AnswerOnce(h.ID); err != nil {
		t.Fatalf("AnswerOnce: %v", err)
	}
	wg.Wait()
	close(statuses)
	for st := range statuses {
		if st != http.StatusOK {
			t.Fatalf("one of 10 waiting flows got status %d, want 200", st)
		}
	}

	// 11th flow must open a NEW held request (once did not grant permanently).
	eleventhDone := make(chan int, 1)
	go func() {
		st, _, conn, err := doConnect(t, proxyAddr, "burst.example:8443", 4*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil {
			eleventhDone <- -1
			return
		}
		eleventhDone <- st
	}()
	held2 := waitForSingleHold(t, srv.Holds)
	if held2[0].ID == h.ID {
		t.Fatalf("11th flow reused old hold ID %s", h.ID)
	}
	if err := srv.Holds.Refuse(held2[0].ID); err != nil {
		t.Fatalf("Refuse 11th: %v", err)
	}
	if st := <-eleventhDone; st != http.StatusForbidden {
		t.Fatalf("11th flow after refuse = %d, want 403", st)
	}

	// Zero-waiter once adds 1 --once rule for the next flow only.
	setTestHoldTimeout(srv.Engine, 80*time.Millisecond)

	st, _, conn, err := doConnect(t, proxyAddr, "zero-wait.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("initial zero-wait flow: status=%d err=%v", st, err)
	}
	held3 := waitForSingleHold(t, srv.Holds)
	if held3[0].Waiting != 0 {
		t.Fatalf("zero-wait waiters = %d, want 0", held3[0].Waiting)
	}
	if err := srv.Holds.AnswerOnce(held3[0].ID); err != nil {
		t.Fatalf("AnswerOnce(zero-wait): %v", err)
	}
	// Next flow passes.
	st, _, conn, err = doConnect(t, proxyAddr, "zero-wait.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusOK {
		t.Fatalf("first flow after zero-wait once: status=%d err=%v", st, err)
	}
	// Second flow opens a new hold and times out with 403.
	st, _, conn, err = doConnect(t, proxyAddr, "zero-wait.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("second flow after zero-wait once: status=%d err=%v", st, err)
	}
}

func TestHoldFiveRefusalsPauseAndPolicyResets(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	// Refusal 1: 4 coalesced flows refused together -> must count as ONE refusal, not 4.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, conn, _ := doConnect(t, proxyAddr, "refuse0.example:8443", 3*time.Second)
			if conn != nil {
				_ = conn.Close()
			}
		}()
	}
	held := waitForSingleHold(t, srv.Holds)
	waitForWaiters(t, srv.Holds, held[0].ID, 4)
	if err := srv.Holds.Refuse(held[0].ID); err != nil {
		t.Fatalf("Refuse coalesced: %v", err)
	}
	wg.Wait()
	snap := srv.Holds.Snapshot()
	if snap.AskPaused || snap.Refusals != 1 {
		t.Fatalf("after 1 coalesced refusal: paused=%v refusals=%d, want false, 1", snap.AskPaused, snap.Refusals)
	}

	// Refusals 2..5: 4 more distinct holds refused.
	for i := 1; i < 5; i++ {
		host := fmt.Sprintf("refuse%d.example:8443", i)
		done := make(chan int, 1)
		go func() {
			st, _, conn, _ := doConnect(t, proxyAddr, host, 3*time.Second)
			if conn != nil {
				_ = conn.Close()
			}
			done <- st
		}()
		h := waitForSingleHold(t, srv.Holds)
		if err := srv.Holds.Refuse(h[0].ID); err != nil {
			t.Fatalf("Refuse #%d: %v", i+1, err)
		}
		if st := <-done; st != http.StatusForbidden {
			t.Fatalf("flow #%d got %d, want 403", i+1, st)
		}
	}

	snap = srv.Holds.Snapshot()
	if !snap.AskPaused || snap.Refusals != 5 {
		t.Fatalf("after 5 refusals: paused=%v refusals=%d, want true, 5", snap.AskPaused, snap.Refusals)
	}

	// 6th unknown host must be refused immediately with "is not allowed" and open NO hold.
	st, body, conn, err := doConnect(t, proxyAddr, "sixth.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden || !strings.Contains(body, "is not allowed") {
		t.Fatalf("6th host while paused: status=%d err=%v body=%q", st, err, body)
	}
	if s := srv.Holds.Snapshot(); len(s.Held) != 0 {
		t.Fatalf("6th host opened a hold while paused: %+v", s.Held)
	}

	// Any policy command resets the refusal count so ask resumes.
	srv.Holds.ReconcilePolicy(true)
	snap = srv.Holds.Snapshot()
	if snap.AskPaused || snap.Refusals != 0 {
		t.Fatalf("after ReconcilePolicy(true): paused=%v refusals=%d, want false, 0", snap.AskPaused, snap.Refusals)
	}

	done := make(chan int, 1)
	go func() {
		st, _, conn, _ := doConnect(t, proxyAddr, "resumed.example:8443", 3*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		done <- st
	}()
	h := waitForSingleHold(t, srv.Holds)
	if err := srv.Holds.AnswerSession(h[0].ID); err != nil {
		t.Fatalf("AnswerSession after reset: %v", err)
	}
	if st := <-done; st != http.StatusOK {
		t.Fatalf("resumed host after reset got %d, want 200", st)
	}
}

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

// TestHoldClientTimersMatrix exercises a fake client for every client in
// docs/research/build-facts.md §2.6:
//   - When answered within the client's timer, the request passes on the first try.
//   - When the client's timer ends before an answer (including pip's 15s attempt
//     timeout), the held request stays open and the retry passes after Enter.
func TestHoldClientTimersMatrix(t *testing.T) {
	type clientTimer struct {
		name             string
		explicitTimeout  time.Duration
		transparentTimer time.Duration
		survivesExplicit bool
		survivesTrans3s  bool
	}
	clients := []clientTimer{
		{name: "python-sdk", explicitTimeout: 600 * time.Second, transparentTimer: 5 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "node-sdk", explicitTimeout: 300 * time.Second, transparentTimer: 10 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "claude-code", explicitTimeout: 180 * time.Second, transparentTimer: 180 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "pip", explicitTimeout: 15 * time.Second, transparentTimer: 15 * time.Second, survivesExplicit: false, survivesTrans3s: true},
		{name: "uv", explicitTimeout: 10 * time.Second, transparentTimer: 10 * time.Second, survivesExplicit: false, survivesTrans3s: true},
		{name: "npm", explicitTimeout: 300 * time.Second, transparentTimer: 10 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "pnpm-11", explicitTimeout: 60 * time.Second, transparentTimer: 10 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "cargo", explicitTimeout: 30 * time.Second, transparentTimer: 30 * time.Second, survivesExplicit: true, survivesTrans3s: true},
		{name: "go-cmd", explicitTimeout: 60 * time.Second, transparentTimer: 10 * time.Second, survivesExplicit: true, survivesTrans3s: true},
	}

	const scaleMs = 4
	scaleDur := func(real time.Duration) time.Duration {
		return time.Duration(int64(real/time.Second) * scaleMs * int64(time.Millisecond))
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	for _, tc := range clients {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.explicitTimeout >= api.DefaultNetworkHoldDur; got != tc.survivesExplicit {
				t.Fatalf("%s explicit %v vs 20s hold: got %v want %v", tc.name, tc.explicitTimeout, got, tc.survivesExplicit)
			}
			if got := tc.transparentTimer > api.MaxTransparentHoldDur; got != tc.survivesTrans3s {
				t.Fatalf("%s transparent %v vs 3s cap: got %v want %v", tc.name, tc.transparentTimer, got, tc.survivesTrans3s)
			}

			toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "20s"
ask_open = "5m"
`
			srv, proxyAddr := newHoldTestServer(t, toml, upAddr)
			setTestHoldTimeout(srv.Engine, scaleDur(api.DefaultNetworkHoldDur))

			// Case A: Answered within client's timer -> passes on first try.
			hostA := tc.name + "-fast.example:8443"
			fastClientTimeout := min(scaleDur(tc.explicitTimeout), 2*time.Second)
			if fastClientTimeout < 30*time.Millisecond {
				fastClientTimeout = 30 * time.Millisecond
			}
			doneA := make(chan int, 1)
			go func() {
				st, _, conn, err := doConnect(t, proxyAddr, hostA, fastClientTimeout)
				if conn != nil {
					_ = conn.Close()
				}
				if err != nil {
					doneA <- -1
					return
				}
				doneA <- st
			}()
			heldA := waitForSingleHold(t, srv.Holds)
			if err := srv.Holds.AnswerSession(heldA[0].ID); err != nil {
				t.Fatalf("AnswerSession(%s): %v", tc.name, err)
			}
			if st := <-doneA; st != http.StatusOK {
				t.Fatalf("%s answered within timer: status=%d, want 200", tc.name, st)
			}

			// Case B: Client timer expires before answer -> held request stays open,
			// retry passes after Enter.
			hostB := tc.name + "-retry.example:8443"
			shortTimeout := min(scaleDur(tc.explicitTimeout), 35*time.Millisecond)
			if !tc.survivesExplicit {
				shortTimeout = scaleDur(tc.explicitTimeout)
			}
			_, _, connB, _ := doConnect(t, proxyAddr, hostB, shortTimeout)
			if connB != nil {
				_ = connB.Close()
			}
			heldB := waitForSingleHold(t, srv.Holds)
			if heldB[0].Host != tc.name+"-retry.example" {
				t.Fatalf("expected held request for %s, got %+v", hostB, heldB[0])
			}
			if err := srv.Holds.AnswerSession(heldB[0].ID); err != nil {
				t.Fatalf("AnswerSession retry(%s): %v", tc.name, err)
			}
			stRetry, _, connRetry, errRetry := doConnect(t, proxyAddr, hostB, 2*time.Second)
			if connRetry != nil {
				_ = connRetry.Close()
			}
			if errRetry != nil || stRetry != http.StatusOK {
				t.Fatalf("%s retry after answer: status=%d err=%v, want 200", tc.name, stRetry, errRetry)
			}
		})
	}
}

// TestHoldPipStyleFirstAttemptFailAndRetryPass models pip's 15s attempt timeout
// against a 20s hold: attempt 1 times out on the client while the hold stays
// open, then pressing Enter (AnswerSession) makes retry attempt 2 pass.
func TestHoldPipStyleFirstAttemptFailAndRetryPass(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("wheel-bytes"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "20s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)
	setTestHoldTimeout(srv.Engine, 180*time.Millisecond)

	// Attempt 1: client times out at 90ms (before the 180ms hold expires).
	_, _, conn1, err1 := doConnect(t, proxyAddr, "pip-pkg.example:8443", 90*time.Millisecond)
	if conn1 != nil {
		_ = conn1.Close()
	}
	if err1 == nil {
		t.Fatal("expected attempt 1 to hit client timeout")
	}

	// Held request stays open with 0 waiters for ask_open.
	held := waitForSingleHold(t, srv.Holds)
	waitForWaiters(t, srv.Holds, held[0].ID, 0)

	// User presses Enter (session allow) after attempt 1 failed.
	if err := srv.Holds.AnswerSession(held[0].ID); err != nil {
		t.Fatalf("AnswerSession: %v", err)
	}

	// Attempt 2 (pip retry): passes immediately!
	st2, _, conn2, err2 := doConnect(t, proxyAddr, "pip-pkg.example:8443", 2*time.Second)
	if err2 != nil || st2 != http.StatusOK || conn2 == nil {
		t.Fatalf("attempt 2 after Enter: status=%d err=%v, want 200", st2, err2)
	}
	_, _ = io.WriteString(conn2, "GET /pkg.whl HTTP/1.1\r\nHost: pip-pkg.example\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn2)
	_ = conn2.Close()
	if !strings.Contains(string(raw), "wheel-bytes") {
		t.Fatalf("attempt 2 response = %q, want wheel-bytes", string(raw))
	}
}

func TestHoldIDNDisplayedWithPunycode(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/auth-fix"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	done := make(chan int, 1)
	go func() {
		st, _, conn, _ := doConnect(t, proxyAddr, "xn--mnchen-3ya.de:8443", 3*time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		done <- st
	}()
	held := waitForSingleHold(t, srv.Holds)
	if held[0].Host != "xn--mnchen-3ya.de" {
		t.Errorf("held.Host = %q, want xn--mnchen-3ya.de", held[0].Host)
	}
	if held[0].UnicodeHost != "münchen.de" {
		t.Errorf("held.UnicodeHost = %q, want münchen.de", held[0].UnicodeHost)
	}
	if held[0].Registrable != "xn--mnchen-3ya.de" {
		t.Errorf("held.Registrable = %q, want xn--mnchen-3ya.de", held[0].Registrable)
	}
	_ = srv.Holds.Refuse(held[0].ID)
	<-done
}

func TestHoldManagerEmitsInMonotonicRevisionOrder(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/order",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var (
		mu       sync.Mutex
		revs     []uint64
		outOrder bool
	)
	hm := NewHoldManager(eng, HoldOptions{
		OnChange: func(ev HoldStateEvent) {
			// Introduce tiny jitter to expose unlocked concurrent emit races.
			time.Sleep(time.Millisecond)
			mu.Lock()
			if len(revs) > 0 && ev.Revision <= revs[len(revs)-1] {
				outOrder = true
			}
			revs = append(revs, ev.Revision)
			mu.Unlock()
		},
	})
	t.Cleanup(hm.Close)

	const flows = 8
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := range flows {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			host := fmt.Sprintf("order-%d.example", idx%3)
			_ = hm.Wait(ctx, host, 443, false)
		}(i)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := hm.Snapshot()
		if len(snap.Held) == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		for _, h := range snap.Held {
			_ = hm.AnswerSession(h.ID)
		}
		if len(hm.Snapshot().Held) == 0 {
			break
		}
	}
	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if outOrder {
		t.Fatalf("HoldStateEvent emitted out of revision order: %v", revs)
	}
	if len(revs) == 0 {
		t.Fatal("expected at least one emitted HoldStateEvent")
	}
}

func TestHoldPolicyAllowOnceMultiWaiterAndZeroWaiter(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/once-cli"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	// Part A: policy allow <host> --once with 4 coalesced waiters releases ALL 4
	// waiters and closes the hold (matching AnswerOnce and --once help).
	const n = 4
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, conn, err := doConnect(t, proxyAddr, "multi-once.example:8443", 4*time.Second)
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				statuses <- -1
				return
			}
			statuses <- st
		}()
	}
	held := waitForSingleHold(t, srv.Holds)
	_ = waitForWaiters(t, srv.Holds, held[0].ID, n)

	if err := srv.Holds.AllowOnceTarget("multi-once.example:8443", 0); err != nil {
		t.Fatalf("AllowOnceTarget multi-waiter: %v", err)
	}
	wg.Wait()
	close(statuses)
	for st := range statuses {
		if st != http.StatusOK {
			t.Fatalf("multi-waiter flow got status %d, want 200", st)
		}
	}
	if snap := srv.Holds.Snapshot(); len(snap.Held) != 0 {
		t.Fatalf("hold still open after AllowOnceTarget multi-waiter: %+v", snap.Held)
	}

	// Next flow must open a NEW hold (no leftover once use).
	setTestHoldTimeout(srv.Engine, 80*time.Millisecond)
	st, _, conn, err := doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("5th flow after multi-waiter --once: status=%d err=%v, want 403", st, err)
	}

	// Part B: 0-waiter open hold (in ask_open) cleared by policy allow --once,
	// leaving 1 --once use for retry and recording 0 refusals.
	heldZero := waitForSingleHold(t, srv.Holds)
	if heldZero[0].Waiting != 0 {
		t.Fatalf("expected 0 waiters on ask_open hold, got %d", heldZero[0].Waiting)
	}
	if err := srv.Holds.AllowOnceTarget("multi-once.example:8443", 0); err != nil {
		t.Fatalf("AllowOnceTarget zero-waiter: %v", err)
	}
	snap := srv.Holds.Snapshot()
	if len(snap.Held) != 0 {
		t.Fatalf("0-waiter hold remained open after AllowOnceTarget: %+v", snap.Held)
	}
	if snap.Refusals != 0 {
		t.Fatalf("Refusals = %d, want 0", snap.Refusals)
	}
	// Retry succeeds once.
	st, _, conn, err = doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusOK {
		t.Fatalf("retry after zero-waiter AllowOnceTarget: status=%d err=%v, want 200", st, err)
	}
	// Following flow is held again.
	st, _, conn, err = doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("second flow after retry: status=%d err=%v, want 403", st, err)
	}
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
