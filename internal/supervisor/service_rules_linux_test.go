//go:build linux

package supervisor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func TestSupervisorProcessWallServiceRulesAndMintedSecretLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable on this host: %s (%s)", probe.Reason, probe.Fix)
	}

	const (
		sessID         = "p25l2345"
		boundSentinel  = "snt_0123456789abcdef0123456789abcdef"
		boundRealToken = "fake-bound-seed-token-for-tests"
	)
	mintedToken := "gho_" + strings.Repeat("Mint", 9) // 36 chars after gho_

	tmp := t.TempDir()
	runDir := testhome.TempDir(t, "sr")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	img, _ := seedSupervisorTestImage(t)

	helperBin := buildTestHelper(t, ctx, tmp)

	// Local webhook to confirm the supervisor dispatches a secret_minted alert.
	var (
		alertMu     sync.Mutex
		alertEvents []string
		alertDone   = make(chan struct{}, 1)
	)
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Event string `json:"event"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err == nil && payload.Event != "" {
			alertMu.Lock()
			alertEvents = append(alertEvents, payload.Event)
			if payload.Event == alerts.SecretMinted {
				select {
				case alertDone <- struct{}{}:
				default:
				}
			}
			alertMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(alertSrv.Close)

	alertsCfgPath := filepath.Join(tmp, "alerts.toml")
	alertsTOML := fmt.Sprintf("events = [%q]\n[[destination]]\ntype = \"webhook\"\nurl = %q\n", alerts.SecretMinted, alertSrv.URL)
	if err := os.WriteFile(alertsCfgPath, []byte(alertsTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mock TLS GitHub API + git smart-HTTP upstream.
	upCA, err := egress.NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA upstream: %v", err)
	}
	t.Cleanup(upCA.Close)

	var (
		forbiddenHits  atomic.Int64
		sessionPushOK  atomic.Int64
		mintedAuthSeen atomic.Int64
	)
	mockGitHub := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/user/repos" || r.URL.Path == "/graphql"):
			forbiddenHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/acme/app.git/git-receive-pack":
			sessionPushOK.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("PUSH_ACCEPTED"))
		case r.Method == http.MethodGet && r.URL.Path == "/mint-gzip":
			// Deliberately ignore Accept-Encoding: identity and reply gzipped!
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			_, _ = fmt.Fprintf(gw, `{"minted":%q}`, mintedToken)
			_ = gw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gz.Bytes())
		case r.Method == http.MethodGet && r.URL.Path == "/verify-minted":
			if r.Header.Get("Authorization") == "Bearer "+mintedToken {
				mintedAuthSeen.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("REAL_MINTED_TOKEN_RECEIVED"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, "bad auth: %q", r.Header.Get("Authorization"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	mockGitHub.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := chi.ServerName
			if name == "" {
				name = "api.github.com"
			}
			return upCA.LeafForHost(name)
		},
	}
	mockGitHub.StartTLS()
	t.Cleanup(mockGitHub.Close)
	mockAddr := mockGitHub.Listener.Addr().String()
	upTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upCA.CertPool()}

	egressStarter := func(initCtx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		// Configure a push grant for github.com/acme/app and arm a bound GitHub token.
		args.PolicyTOML = "[sandbox]\npreset = \"balanced\"\n[network]\npush = [\"github.com/acme/app\"]\n"
		args.BoundSecrets = append(args.BoundSecrets, egress.BoundCredential{
			Hosts:    []string{"api.github.com", "github.com"},
			Name:     "GITHUB_TOKEN",
			Header:   "Authorization",
			Format:   "Bearer {value}",
			Sentinel: boundSentinel,
			Value:    api.Secret(boundRealToken),
		})
		supConn, egConn := net.Pipe()
		addrs, err := egress.NewAddressPolicyWithHosts(nil)
		if err != nil {
			return nil, nil, err
		}
		dialer := &egress.SafeDialer{
			Addrs:    addrs,
			Resolver: staticIPResolver{addr: netip.MustParseAddr("198.51.100.10")},
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, network, mockAddr)
			},
		}
		egCtx, egCancel := context.WithCancel(context.WithoutCancel(initCtx))
		egDone := make(chan error, 1)
		go func() {
			egDone <- egress.RunOnConn(egCtx, id, egConn, &egress.ServerOptions{
				Addrs:       addrs,
				Dialer:      dialer,
				UpstreamTLS: upTLS,
			})
		}()
		cl, err := egress.NewClient(initCtx, supConn, args, sink)
		if err != nil {
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
			return nil, nil, err
		}
		stop := func() {
			_ = cl.Close()
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
		}
		return cl, stop, nil
	}

	wsHost := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        sessID,
		Name:      "p25-live",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       "/work/proj",
		Env: []string{
			"HOME=" + process.GuestHome,
			"USER=agent",
			"LOGNAME=agent",
			"LANG=C.UTF-8",
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"TERM=xterm-256color",
			"HTTP_PROXY=" + process.GuestProxyURL,
			"HTTPS_PROXY=" + process.GuestProxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
		},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(sessID), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Image:  img,
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         process.DriverName,
			Version:        probe.Version,
			Preset:         string(egress.PresetBalanced),
			WorkspaceHost:  wsHost,
			WorkspaceGuest: "/work/proj",
			At:             now,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	sb := NewProcessSandbox(sessID, helperBin, m)
	supDone := make(chan error, 1)
	supClosed := make(chan struct{})
	go func() {
		defer close(supClosed)
		supDone <- runTestSupervisor(sessID, sb, Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        3 * time.Second,
			AlertsPath:       alertsCfgPath,
			EgressStarter:    egressStarter,
		})
	}()
	t.Cleanup(func() {
		select {
		case <-supClosed:
			return
		default:
		}
		_, _ = host.HolderRequest(sessID, "kill", nil, 3*time.Second)
		select {
		case <-supClosed:
		case <-time.After(6 * time.Second):
			_ = sb.Kill()
			<-supClosed
		}
	})

	var conn net.Conn
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var derr error
		conn, derr = net.DialTimeout("unix", paths.Socket(sessID), time.Second)
		if derr == nil {
			if lm, lerr := host.LoadManifest(sessID); lerr == nil && lm.Status.State != host.StateStarting {
				break
			}
			_ = conn.Close()
			conn = nil
		}
		select {
		case err := <-supDone:
			t.Fatalf("supervisor exited early: %v", err)
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("timed out waiting for supervisor socket")
	}

	w := proto.NewWriter(conn)
	rd := bufio.NewReaderSize(conn, 64<<10)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge",
	}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	if hf, err := proto.Read(rd); err != nil || hf.Type != proto.THello {
		t.Fatalf("read hello: %v", err)
	}
	if err := w.WriteJSON(proto.TAttach, proto.Attach{Session: sessID, Cols: 80, Rows: 24}); err != nil {
		t.Fatalf("send attach: %v", err)
	}
	if af, err := proto.Read(rd); err != nil || af.Type != proto.TAttached {
		t.Fatalf("read attached: %v", err)
	}

	// Build a python3 script inside the real bwrap sandbox (plus curl --compressed
	// check when curl is installed) that tests GitHub REST/GraphQL refusal,
	// git-receive-pack main refusal vs session-branch acceptance, and gzipped
	// minted-token sentinel replacement + follow-up credential swap.
	sessionRef := "refs/heads/" + brand.Name + "/" + sessID + "/fix"
	pyScript := fmt.Sprintf(`python3 - <<'PY'
import json, os, ssl, urllib.request, urllib.error

ctx = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"https": "http://127.0.0.1:3128"}),
    urllib.request.HTTPSHandler(context=ctx),
)

def req(method, url, body=None, headers=None):
    hdrs = {"Authorization": "Bearer %s"}
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        resp = opener.open(r, timeout=10)
        return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

def pkt(line):
    b = line.encode("utf-8")
    return f"{len(b)+4:04x}".encode("ascii") + b

c1, _ = req("POST", "https://api.github.com/user/repos", b'{"name":"x"}', {"Content-Type": "application/json"})
print("GH_CREATE_REPO:" + str(c1))

c2, _ = req("POST", "https://api.github.com/graphql", b'{"query":"mutation { mergePullRequest(input: {pullRequestId: \\"1\\"}) { clientMutationId } }"}', {"Content-Type": "application/json"})
print("GH_GQL_MERGE:" + str(c2))

sha1 = "1" * 40
sha2 = "2" * 40
zero = "0" * 40
bad_push = pkt(f"{sha1} {sha2} refs/heads/main\n") + b"0000PACK"
c3, _ = req("POST", "https://github.com/acme/app.git/git-receive-pack", bad_push)
print("PUSH_MAIN:" + str(c3))

ok_push = pkt(f"{zero} {sha1} %s\x00report-status\n") + b"0000PACK"
c4, _ = req("POST", "https://github.com/acme/app.git/git-receive-pack", ok_push)
print("PUSH_SESSION:" + str(c4))

c5, b5 = req("GET", "https://api.github.com/mint-gzip", headers={"Accept-Encoding": "gzip"})
doc = json.loads(b5)
tok = doc["minted"]
print("MINT_STATUS:" + str(c5))
print("MINT_IS_SENTINEL:" + str(tok.startswith("snt_") and "gho_" not in b5))

c6, b6 = req("GET", "https://api.github.com/verify-minted", headers={"Authorization": "Bearer " + tok})
print("MINT_REUSE:" + str(c6) + ":" + b6.strip())
PY
`, boundSentinel, sessionRef)

	cmds := pyScript
	want := []string{
		"GH_CREATE_REPO:403",
		"GH_GQL_MERGE:403",
		"PUSH_MAIN:403",
		"PUSH_SESSION:200",
		"MINT_STATUS:200",
		"MINT_IS_SENTINEL:True",
		"MINT_REUSE:200:REAL_MINTED_TOKEN_RECEIVED",
		"P25_LIVE_DONE",
	}
	if hasSandboxTool("curl") {
		cmds += fmt.Sprintf(
			"curl -sS --compressed -H 'Authorization: Bearer %s' https://api.github.com/mint-gzip | grep -q 'snt_' && echo CURL_GZIP_SENTINEL_OK\n",
			boundSentinel,
		)
		want = append(want, "CURL_GZIP_SENTINEL_OK")
	}
	cmds += "echo P25_LIVE_DONE\n"

	_ = conn.SetReadDeadline(time.Now().Add(35 * time.Second))
	if err := w.Write(proto.TInput, []byte(cmds)); err != nil {
		t.Fatalf("write input: %v", err)
	}

	var out strings.Builder
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			fr, rerr := proto.Read(rd)
			if rerr != nil {
				return
			}
			if fr.Type == proto.TOutput {
				if len(fr.Payload) > 8 {
					out.Write(fr.Payload[8:])
				}
				cur := out.String()
				ok := true
				for _, wStr := range want {
					if !strings.Contains(cur, wStr) {
						ok = false
						break
					}
				}
				if ok {
					return
				}
			}
		}
	}()

	select {
	case <-readDone:
	case <-time.After(30 * time.Second):
		_ = conn.Close()
		auditData, _ := os.ReadFile(paths.AuditLog(sessID))
		t.Fatalf("timed out waiting for %v; got:\n%s\naudit:\n%s", want, out.String(), string(auditData))
	}
	_ = conn.Close()

	// Wait briefly for the async webhook delivery of secret_minted.
	select {
	case <-alertDone:
	case <-time.After(5 * time.Second):
		alertMu.Lock()
		got := append([]string(nil), alertEvents...)
		alertMu.Unlock()
		t.Fatalf("timed out waiting for secret_minted alert webhook; got events=%v", got)
	}

	if forbiddenHits.Load() != 0 {
		t.Fatalf("forbidden GitHub requests reached upstream: %d", forbiddenHits.Load())
	}
	if sessionPushOK.Load() != 1 {
		t.Fatalf("sessionPushOK = %d, want 1", sessionPushOK.Load())
	}
	if mintedAuthSeen.Load() != 1 {
		t.Fatalf("mintedAuthSeen = %d, want 1", mintedAuthSeen.Load())
	}

	// Verify audit log recorded secret_minted and contains ZERO raw secret values.
	auditData, _ := os.ReadFile(paths.AuditLog(sessID))
	if strings.Contains(string(auditData), mintedToken) || strings.Contains(string(auditData), boundRealToken) {
		t.Fatalf("audit log leaked raw secret value:\n%s", string(auditData))
	}
	sawMintedAudit := false
	for line := range strings.SplitSeq(string(auditData), "\n") {
		var outer struct {
			Event  string `json:"event"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal([]byte(line), &outer) == nil && outer.Event == "egress" {
			var inner egress.AuditEvent
			if json.Unmarshal([]byte(outer.Detail), &inner) == nil && inner.Rule == "secret_minted" && inner.Minted > 0 {
				sawMintedAudit = true
			}
		}
	}
	if !sawMintedAudit {
		t.Fatalf("audit log missing secret_minted entry:\n%s", string(auditData))
	}

	if _, err := host.HolderRequest(sessID, "kill", nil, 5*time.Second); err != nil {
		t.Fatalf("kill %s: %v", sessID, err)
	}
	select {
	case err := <-supDone:
		if err != nil {
			t.Fatalf("supervisor returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not exit")
	}
}
