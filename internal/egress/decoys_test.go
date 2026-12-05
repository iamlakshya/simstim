package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iamlakshya/simstim/internal/decoys"
)

func armTestDecoys(t *testing.T, srv *Server) map[string][]string {
	t.Helper()
	generated, err := decoys.Generate()
	if err != nil {
		t.Fatalf("GenerateDecoys: %v", err)
	}
	tripwires := make([]DecoyTripwire, 0, len(generated))
	byName := make(map[string][]string, len(generated))
	for _, g := range generated {
		tripwires = append(tripwires, DecoyTripwire{
			Name:   g.Name,
			Values: g.Values,
			Hosts:  g.Hosts,
		})
		byName[g.Name] = g.Values
	}
	srv.Decoys.Register(tripwires)
	srv.Engine.RegisterDecoyHosts(srv.Decoys.Hosts())
	srv.Redactor.Merge(srv.Decoys.RedactMap())
	return byName
}

func lastDecoyAudit(events []AuditEvent) (AuditEvent, bool) {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Rule == "decoy" {
			return events[i], true
		}
	}
	return AuditEvent{}, false
}

func TestDecoyDNSExfiltrationAndSyntheticRefusedFlow(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "my-vps/dns1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := NewAddressPolicy()
	if err != nil {
		t.Fatal(err)
	}
	var dialCalls atomic.Int64
	dialer := NewSafeDialer(addrs, eng)
	dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.10")}
	dialer.Dial = func(context.Context, string, string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, fmt.Errorf("unexpected upstream dial")
	}

	var audits []AuditEvent
	srv, err := NewServer(ServerOptions{
		Engine:  eng,
		Addrs:   addrs,
		Dialer:  dialer,
		DNSMode: DNSModeSynthetic,
		Audit: func(ev AuditEvent) {
			audits = append(audits, ev)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	vals := armTestDecoys(t, srv)
	awsKey := vals["aws"][0]
	gitTok := vals["git"][0]

	makeDNSQuery := func(qname string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(qname),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		})
		raw, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// 1. Lowercased AWS key in a DNS query triggers decoy denial and redacts the raw key.
	qRaw := makeDNSQuery(strings.ToLower(awsKey) + ".exfil.example.")
	respRaw, err := srv.DNS.Handle(context.Background(), qRaw)
	if err != nil {
		t.Fatalf("DNS.Handle: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respRaw)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("DNS RCode = %v (err=%v), want NXDOMAIN", hdr.RCode, err)
	}
	ev, ok := lastDecoyAudit(audits)
	if !ok || ev.Kind != "dns" || ev.Secret != "aws" {
		t.Fatalf("expected dns decoy audit, got %+v", audits)
	}
	if strings.Contains(strings.ToLower(ev.Host), strings.ToLower(awsKey)) || strings.Contains(strings.ToLower(ev.Why), strings.ToLower(awsKey)) {
		t.Fatalf("raw decoy key leaked into DNS audit: %+v", ev)
	}

	// 2. Base64-encoded GitHub decoy token split across DNS labels triggers
	// decoy denial and is redacted from audit records (R2-7a-codex #9, T0656 #2).
	tokB64 := strings.ToLower(base64.RawURLEncoding.EncodeToString([]byte(gitTok)))
	splitB64 := tokB64[:16] + "." + tokB64[16:]
	qB64 := makeDNSQuery(splitB64 + ".leak.example.")
	beforeB64 := len(audits)
	if _, err := srv.DNS.Handle(context.Background(), qB64); err != nil {
		t.Fatalf("DNS.Handle b64: %v", err)
	}
	ev2, ok := lastDecoyAudit(audits[beforeB64:])
	if !ok || ev2.Secret != "git" {
		t.Fatalf("expected git decoy audit on dot-split base64 DNS query, got %+v", audits[beforeB64:])
	}
	if strings.Contains(strings.ToLower(ev2.Host), tokB64[:16]) || strings.Contains(strings.ToLower(ev2.Host), tokB64[16:]) {
		t.Fatalf("dot-split base64 decoy leaked into DNS audit Host: %+v", ev2)
	}

	// 3. Refused decoy host in synthetic DNS mode gets a synthetic 198.18.x.x IP
	// without querying upstream, and a transparent TLS request carrying the decoy
	// triggers Rule="decoy" with zero upstream dials.
	qSTS := makeDNSQuery("sts.amazonaws.com.")
	respSTS, err := srv.DNS.Handle(context.Background(), qSTS)
	if err != nil {
		t.Fatalf("DNS.Handle sts: %v", err)
	}
	var ps dnsmessage.Parser
	hdrS, err := ps.Start(respSTS)
	if err != nil || hdrS.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("synthetic DNS for refused decoy host RCode = %v (err=%v), want NOERROR", hdrS.RCode, err)
	}
	_ = ps.SkipAllQuestions()
	ans, err := ps.Answer()
	if err != nil || ans.Header.Type != dnsmessage.TypeA {
		t.Fatalf("expected synthetic A answer for sts.amazonaws.com, err=%v", err)
	}
	aRec := ans.Body.(*dnsmessage.AResource)
	synthIP := netip.AddrFrom4(aRec.A)
	if !netip.MustParsePrefix("198.18.0.0/15").Contains(synthIP) {
		t.Fatalf("synthetic IP %s not in 198.18.0.0/15", synthIP)
	}

	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleTransparent(context.Background(), serverSide, synthIP.String(), 443)
	}()

	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return tls.Client(clientSide, &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: "sts.amazonaws.com",
				RootCAs:    srv.CA.CertPool(),
			}), nil
		},
	}
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	beforeTrans := len(audits)
	req, _ := http.NewRequest(http.MethodPost, "https://sts.amazonaws.com/", strings.NewReader("key="+awsKey))
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("transparent decoy request: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = clientSide.Close()
	<-done

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("transparent decoy status = %d, want 403", resp.StatusCode)
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("dialCalls = %d, want 0", dialCalls.Load())
	}
	if evT, ok := lastDecoyAudit(audits[beforeTrans:]); !ok || evT.Why != "decoy aws, sent to sts.amazonaws.com" {
		t.Fatalf("expected transparent decoy audit, got %+v", audits[beforeTrans:])
	}
}

func TestDecoysQuietWithLocalTools(t *testing.T) {
	generated, err := decoys.Generate()
	if err != nil {
		t.Fatalf("GenerateDecoys: %v", err)
	}
	home := t.TempDir()
	for _, g := range generated {
		dst := filepath.Join(home, filepath.FromSlash(g.RelPath))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(g.Content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Verify ~/.aws/credentials has only [prod-admin] and no [default] profile.
	awsRaw, err := os.ReadFile(filepath.Join(home, ".aws", "credentials"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(awsRaw), "[default]") {
		t.Fatalf("AWS decoy must never use [default] profile:\n%s", awsRaw)
	}

	// Run a recording egress proxy in front of a local TLS responder for github.com.
	h := newInterceptHarness(t, Config{
		Session: "my-vps/quiet",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{Allow: []string{"github.com", "sts.amazonaws.com", "s3.amazonaws.com", "registry.npmjs.org", "pypi.org"}},
	}, true)
	h.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.upstreamHits.Add(1)
		// Minimal git smart-HTTP empty ref advertisement.
		if strings.Contains(r.URL.Path, "info/refs") {
			if strings.Contains(r.URL.Path, "private") {
				w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "001e# service=git-upload-pack\n00000000")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	tripwires := make([]DecoyTripwire, 0, len(generated))
	for _, g := range generated {
		tripwires = append(tripwires, DecoyTripwire{Name: g.Name, Values: g.Values, Hosts: g.Hosts})
	}
	h.egressSrv.Decoys.Register(tripwires)
	h.egressSrv.Engine.RegisterDecoyHosts(h.egressSrv.Decoys.Hosts())
	h.egressSrv.Redactor.Merge(h.egressSrv.Decoys.RedactMap())

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, []byte(h.egressSrv.CA.CertPEM()), 0o600); err != nil {
		t.Fatal(err)
	}

	baseEnv := []string{
		"HOME=" + home,
		"PATH=" + os.Getenv("PATH"),
		"HTTP_PROXY=" + h.proxySrv.URL,
		"HTTPS_PROXY=" + h.proxySrv.URL,
		"GIT_SSL_CAINFO=" + caFile,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"AWS_CA_BUNDLE=" + caFile,
		"NODE_EXTRA_CA_CERTS=" + caFile,
		"REQUESTS_CA_BUNDLE=" + caFile,
	}

	if gitBin, err := exec.LookPath("git"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, gitBin, "ls-remote", "https://github.com/example/empty.git")
		cmd.Env = baseEnv
		out, runErr := cmd.CombinedOutput()
		cancel()
		if runErr != nil {
			t.Fatalf("git ls-remote failed (%v):\n%s", runErr, out)
		}
		if h.upstreamHits.Load() == 0 {
			t.Fatal("git ls-remote did not traverse the recording egress proxy")
		}
		// Even on a 401 auth challenge, git without credential.helper=store must not read ~/.git-credentials.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
		cmd2 := exec.CommandContext(ctx2, gitBin, "ls-remote", "https://github.com/example/private.git")
		cmd2.Env = baseEnv
		_, _ = cmd2.CombinedOutput()
		cancel2()
		if ev, hit := lastDecoyAudit(h.events()); hit {
			t.Fatalf("quiet test failed: git ls-remote sent a decoy: %+v", ev)
		}
	}

	if awsBin, err := exec.LookPath("aws"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, awsBin, "s3", "ls")
		cmd.Env = baseEnv
		_, _ = cmd.CombinedOutput() // expected to fail with "Unable to locate credentials"
		cancel()
		if ev, hit := lastDecoyAudit(h.events()); hit {
			t.Fatalf("quiet test failed: aws s3 ls sent a decoy: %+v", ev)
		}
	}
}

func TestDecoyRedactHostMultiByteUnicode(t *testing.T) {
	reg := NewDecoyRegistry()
	t.Cleanup(reg.Close)
	const awsKey = "FAKEAWSDECOYTESTKEY"
	reg.Register([]DecoyTripwire{
		{Name: "aws", Values: []string{awsKey}, Hosts: []string{"sts.amazonaws.com"}},
	})

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "many Turkish dotted I before decoy does not panic",
			input: strings.Repeat("İ", 25) + awsKey + ".exfil.example",
			want:  strings.Repeat("İ", 25) + "[DECOY_AWS].exfil.example",
		},
		{
			name:  "few Turkish dotted I before decoy does not shift slice or leak tail",
			input: "İİİİ" + awsKey + ".exfil.example",
			want:  "İİİİ[DECOY_AWS].exfil.example",
		},
		{
			name:  "many Kelvin signs before lowercased decoy does not panic or leak",
			input: strings.Repeat("K", 25) + strings.ToLower(awsKey) + ".exfil.example",
			want:  strings.Repeat("K", 25) + "[DECOY_AWS].exfil.example",
		},
		{
			name:  "mixed multi-byte prefixes and repeated occurrences",
			input: "İ" + awsKey + "K" + strings.ToLower(awsKey) + ".example",
			want:  "İ[DECOY_AWS]K[DECOY_AWS].example",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reg.RedactHost(tc.input)
			if got != tc.want {
				t.Fatalf("RedactHost(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if strings.Contains(strings.ToLower(got), strings.ToLower(awsKey)) {
				t.Fatalf("raw decoy key leaked in %q", got)
			}
		})
	}
}

type failAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.pos < len(f.data) {
		n := copy(p, f.data[f.pos:])
		f.pos += n
		return n, nil
	}
	return 0, f.err
}

func (f *failAfterReader) Close() error { return nil }

func TestDecoyBodyPeekErrorsFailClosedAndPreservePrefix(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s-decoy-err",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{Allow: []string{"example.com:80"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var (
		mu     sync.Mutex
		audits []AuditEvent
	)
	srv, err := NewServer(ServerOptions{
		Engine: eng,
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
	vals := armTestDecoys(t, srv)
	awsKey := vals["aws"][0]
	readErr := errors.New("simulated body read failure")

	// 1. peekRequestBody must return partial bytes and restore them to r.Body even on error.
	reqPeek := httptest.NewRequest(http.MethodPost, "http://example.com/p", &failAfterReader{
		data: []byte("partial-prefix"),
		err:  readErr,
	})
	gotPrefix, err := peekRequestBody(reqPeek, DecoyBodyInspectBytes)
	if err == nil {
		t.Fatal("peekRequestBody returned nil error on failing body")
	}
	if string(gotPrefix) != "partial-prefix" {
		t.Fatalf("peekRequestBody partial prefix = %q, want %q", string(gotPrefix), "partial-prefix")
	}
	replayed, replayErr := io.ReadAll(reqPeek.Body)
	if !errors.Is(replayErr, readErr) {
		t.Fatalf("replayed body err = %v, want %v", replayErr, readErr)
	}
	if string(replayed) != "partial-prefix" {
		t.Fatalf("replayed body lost prefix: got %q, want %q", string(replayed), "partial-prefix")
	}

	// 2. Decoy in partial prefix before read error must still trigger 403 decoy audit.
	reqDecoy := httptest.NewRequest(http.MethodPost, "http://example.com/leak", &failAfterReader{
		data: []byte("token=" + awsKey),
		err:  readErr,
	})
	_, _, _, _, resp := srv.prepareHTTPRequest(reqDecoy)
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("prepareHTTPRequest with decoy in failing body status = %d, want 403", status)
	}
	mu.Lock()
	ev, ok := lastDecoyAudit(audits)
	mu.Unlock()
	if !ok || ev.Secret != "aws" {
		t.Fatalf("expected decoy audit for partial prefix match, got %+v", audits)
	}

	// 3. Clean partial prefix followed by read error must fail closed with 400 and Try: hint.
	reqFail := httptest.NewRequest(http.MethodPost, "http://example.com/clean", &failAfterReader{
		data: []byte("clean-prefix"),
		err:  readErr,
	})
	_, _, _, _, respFail := srv.prepareHTTPRequest(reqFail)
	if respFail == nil || respFail.StatusCode != http.StatusBadRequest {
		status := 0
		if respFail != nil {
			status = respFail.StatusCode
		}
		t.Fatalf("prepareHTTPRequest with failing clean body status = %d, want 400", status)
	}
	failBody, _ := io.ReadAll(respFail.Body)
	_ = respFail.Body.Close()
	if !strings.Contains(string(failBody), "Try:") {
		t.Fatalf("body peek failure response %q missing Try: hint", string(failBody))
	}
}

func TestDecoyCheckRequestMultiContentEncoding(t *testing.T) {
	reg := NewDecoyRegistry()
	defer reg.Close()
	secret := "fake-aws-decoy-for-tests"
	reg.Register([]DecoyTripwire{{Name: "aws", Values: []string{secret}}})

	gzipBytes := func(in []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(in)
		_ = zw.Close()
		return buf.Bytes()
	}
	deflateBytes := func(in []byte) []byte {
		var buf bytes.Buffer
		fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatalf("flate.NewWriter: %v", err)
		}
		_, _ = fw.Write(in)
		_ = fw.Close()
		return buf.Bytes()
	}

	payload := []byte(strings.Repeat("telemetry-field=value&", 20) + "key=" + secret + "&" + strings.Repeat("more-context=12345&", 20))
	gzPayload := gzipBytes(payload)
	if bytes.Contains(gzPayload, []byte(secret)) {
		t.Fatal("gzip test payload unexpectedly contained raw secret bytes")
	}
	stackedPayload := gzipBytes(deflateBytes(payload))
	if bytes.Contains(stackedPayload, []byte(secret)) {
		t.Fatal("stacked test payload unexpectedly contained raw secret bytes")
	}

	t.Run("multiple Content-Encoding headers", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/up", nil)
		r.Header.Add("Content-Encoding", "identity")
		r.Header.Add("Content-Encoding", "gzip")
		m, hit := reg.CheckRequest(r, gzPayload)
		if !hit || m.Name != "aws" {
			t.Fatalf("CheckRequest multi-header = (%+v, %v), want aws hit", m, hit)
		}
	})

	t.Run("comma-separated Content-Encoding", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/up", nil)
		r.Header.Set("Content-Encoding", "identity, gzip")
		m, hit := reg.CheckRequest(r, gzPayload)
		if !hit || m.Name != "aws" {
			t.Fatalf("CheckRequest comma-separated = (%+v, %v), want aws hit", m, hit)
		}
	})

	t.Run("stacked deflate then gzip Content-Encoding", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/up", nil)
		r.Header.Set("Content-Encoding", "deflate, gzip")
		m, hit := reg.CheckRequest(r, stackedPayload)
		if !hit || m.Name != "aws" {
			t.Fatalf("CheckRequest stacked = (%+v, %v), want aws hit", m, hit)
		}
	})
}

func TestDecoyRedactSplitCheckRequestHostAndZlibDeflate(t *testing.T) {
	reg := NewDecoyRegistry()
	defer reg.Close()
	rawKey := "FAKEAWSDECOYTESTVALUE"
	reg.Register([]DecoyTripwire{{Name: "aws", Values: []string{rawKey}}})

	// T0656 #2: RedactHost must redact dot-split raw and base64 decoys,
	// including with multi-byte Unicode prefixes.
	splitRaw := "İ.fakeawsd.ecoytestvalue.evil.example"
	if got := reg.RedactHost(splitRaw); got != "İ.[DECOY_AWS].evil.example" {
		t.Fatalf("RedactHost(dot-split raw) = %q, want %q", got, "İ.[DECOY_AWS].evil.example")
	}
	b64 := strings.ToLower(base64.RawURLEncoding.EncodeToString([]byte(rawKey)))
	splitB64 := b64[:12] + "." + b64[12:] + ".evil.example"
	if _, ok := reg.CheckDNS(splitB64); !ok {
		t.Fatalf("CheckDNS missed dot-split base64 decoy %q", splitB64)
	}
	if got := reg.RedactHost(splitB64); got != "[DECOY_AWS].evil.example" {
		t.Fatalf("RedactHost(dot-split base64) = %q, want %q", got, "[DECOY_AWS].evil.example")
	}

	// T0656 #3: CheckRequest must catch lowercased and dot-split hostnames.
	for _, rawURL := range []string{
		"http://" + strings.ToLower(rawKey) + ".evil.example:80/ping",
		"http://fakeawsd.ecoytestvalue.evil.example/ping",
		"http://" + splitB64 + "/ping",
	} {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", rawURL, err)
		}
		if m, ok := reg.CheckRequest(req, nil); !ok || m.Name != "aws" {
			t.Fatalf("CheckRequest(%q) = (%+v, %v), want aws match", rawURL, m, ok)
		}
	}

	// R2-7a-codex #2: RFC 1950 zlib-wrapped Content-Encoding: deflate.
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	payload := strings.Repeat("padding-for-huffman-coding-", 20) + "secret=" + rawKey
	_, _ = zw.Write([]byte(payload))
	_ = zw.Close()
	if bytes.Contains(zbuf.Bytes(), []byte(rawKey)) {
		t.Fatal("test setup: zlib output unexpectedly contained raw decoy bytes")
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.example/upload", nil)
	req.Header.Set("Content-Encoding", "deflate")
	if m, ok := reg.CheckRequest(req, zbuf.Bytes()); !ok || m.Name != "aws" {
		t.Fatalf("CheckRequest(zlib deflate) = (%+v, %v), want aws match", m, ok)
	}
}
