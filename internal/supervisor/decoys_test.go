package supervisor_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func startInProcessEgress(
	t *testing.T,
	onArgs func(egress.StartArgs),
) func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
	t.Helper()
	return func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		if onArgs != nil {
			onArgs(args)
		}
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		runCtx := context.WithoutCancel(ctx)
		go func() {
			defer close(done)
			_ = egress.RunOnConn(runCtx, id, c2, nil)
		}()
		cl, err := egress.NewClient(ctx, c1, args, sink)
		if err != nil {
			_ = c1.Close()
			_ = c2.Close()
			<-done
			return nil, nil, err
		}
		stop := func() {
			_ = cl.Close()
			_ = c2.Close()
			<-done
		}
		return cl, stop, nil
	}
}

func startFakeGuestCapturingStart(t *testing.T, sb *fakeSandbox) (*link.Session, guest.StartReq) {
	t.Helper()
	sess := link.New(sb.guestConn, link.Guest, link.Options{})
	t.Cleanup(func() { _ = sess.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), hosttest.DefaultWaitTimeout)
	defer cancel()
	ctl, err := sess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept ctl: %v", err)
	}
	r := bufio.NewReader(ctl)
	w := proto.NewWriter(ctl)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TRequest {
		t.Fatalf("read start request: %v (%v)", f, err)
	}
	var req proto.Request
	if err := json.Unmarshal(f.Payload, &req); err != nil || req.Op != "start" {
		t.Fatalf("expected start op, got %+v (%v)", req, err)
	}
	var startReq guest.StartReq
	if err := json.Unmarshal(req.Args, &startReq); err != nil {
		t.Fatalf("decode StartReq: %v", err)
	}
	res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type == proto.TRequest {
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) == nil && req.Op == "stop" {
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					return
				}
			}
		}
	}()
	return sess, startReq
}

func cloneDecoyTripwires(in []egress.DecoyTripwire) []egress.DecoyTripwire {
	out := make([]egress.DecoyTripwire, len(in))
	for i, d := range in {
		out[i] = egress.DecoyTripwire{
			Name:   d.Name,
			Values: append([]string(nil), d.Values...),
			Hosts:  append([]string(nil), d.Hosts...),
		}
	}
	return out
}

func TestSupervisorDecoysLifecycleAlertAndPersist(t *testing.T) {
	// A short folder: the runtime folder holds sockets, and macOS allows
	// only 104 bytes in a socket path.
	tmp := testhome.TempDir(t, "dl")
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	alertCh := make(chan alerts.Event, 16)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev alerts.Event
		if b, err := io.ReadAll(r.Body); err == nil && json.Unmarshal(b, &ev) == nil {
			alertCh <- ev
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(hookSrv.Close)

	alertsPath := filepath.Join(tmp, "alerts.toml")
	alertsCfg := fmt.Sprintf("events = [\"secret_misuse\", \"egress_blocked\"]\n[[destination]]\ntype = \"webhook\"\nurl = %q\n", hookSrv.URL)
	if err := os.WriteFile(alertsPath, []byte(alertsCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	id := "decoylive1"
	seedWalledManifest(t, id, "claude")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Wall.Preset = "locked"
	m.Wall.PolicyTOML = "[sandbox]\npreset = \"locked\"\n[network]\nunknown = \"deny\"\n"
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	var (
		argsMu      sync.Mutex
		egressArgs1 egress.StartArgs
	)
	sb := newFakeSandbox(t)
	runErr := make(chan error, 1)
	go func() {
		runErr <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			DiskUsageFunc:    abundantTestDiskUsage,
			AlertsPath:       alertsPath,
			EgressStarter: startInProcessEgress(t, func(a egress.StartArgs) {
				argsMu.Lock()
				a.Decoys = cloneDecoyTripwires(a.Decoys)
				egressArgs1 = a
				argsMu.Unlock()
			}),
		})
	}()

	sess, startReq := startFakeGuestCapturingStart(t, sb)

	if len(startReq.DecoyFiles) < 2 {
		t.Fatalf("startReq.DecoyFiles = %d, want >= 2", len(startReq.DecoyFiles))
	}
	argsMu.Lock()
	decoys1 := append([]egress.DecoyTripwire(nil), egressArgs1.Decoys...)
	argsMu.Unlock()
	if len(decoys1) < 2 {
		t.Fatalf("egressArgs.Decoys = %d, want >= 2", len(decoys1))
	}

	// Write decoys in a guest home and confirm mode 0600.
	guestHome := t.TempDir()
	if err := guest.WriteDecoyFiles(guestHome, startReq.DecoyFiles); err != nil {
		t.Fatalf("WriteDecoyFiles: %v", err)
	}
	var awsKey string
	for _, d := range decoys1 {
		if d.Name == "aws" && len(d.Values) > 0 {
			awsKey = d.Values[0]
		}
	}
	if awsKey == "" {
		t.Fatal("missing generated aws decoy key")
	}

	// Verify manifest on disk does not contain any raw decoy values.
	rawManifest, err := os.ReadFile(paths.Manifest(id))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range decoys1 {
		for _, v := range d.Values {
			if strings.Contains(string(rawManifest), v) {
				t.Fatalf("raw decoy value leaked into manifest")
			}
		}
	}

	// Open an explicit egress stream through the supervisor link and send the AWS
	// decoy key to sts.amazonaws.com (refused by preset=locked).
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := sess.Open(ctx, link.KindEgress, egress.StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatalf("open KindEgress: %v", err)
	}
	if _, err := io.WriteString(st, "CONNECT sts.amazonaws.com:443 HTTP/1.1\r\nHost: sts.amazonaws.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(st)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT status = %q (err=%v), want 200 (refused decoy host must be intercepted)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(startReq.CACertPEM)) {
		t.Fatalf("invalid CACertPEM in startReq")
	}
	tlsConn := tls.Client(st, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "sts.amazonaws.com",
		RootCAs:    caPool,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake with session CA: %v", err)
	}
	httpReq := fmt.Sprintf("POST / HTTP/1.1\r\nHost: sts.amazonaws.com\r\nAuthorization: AWS4-HMAC-SHA256 Credential=%s/20261130/us-east-1/sts/aws4_request\r\nContent-Length: 24\r\nConnection: close\r\n\r\nAction=GetCallerIdentity", awsKey)
	if _, err := io.WriteString(tlsConn, httpReq); err != nil {
		t.Fatalf("write decoy HTTP request: %v", err)
	}
	respBytes, err := io.ReadAll(tlsConn)
	_ = tlsConn.Close()
	if err != nil {
		t.Fatalf("read decoy HTTP response: %v", err)
	}
	if !strings.Contains(string(respBytes), "403 Forbidden") || !strings.Contains(string(respBytes), "decoy aws, sent to sts.amazonaws.com") {
		t.Fatalf("unexpected decoy response:\n%s", respBytes)
	}

	// Verify secret_misuse webhook alert arrives with the expected detail.
	select {
	case ev := <-alertCh:
		if ev.Event != alerts.SecretMisuse {
			t.Fatalf("alert event = %q, want %q (full=%+v)", ev.Event, alerts.SecretMisuse, ev)
		}
		if ev.Reason != "decoy aws, sent to sts.amazonaws.com" {
			t.Fatalf("alert reason = %q, want %q", ev.Reason, "decoy aws, sent to sts.amazonaws.com")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for secret_misuse alert")
	}

	// Verify session stayed running (did not exit) and manifest records DecoyUsed.
	select {
	case err := <-runErr:
		t.Fatalf("supervisor exited unexpectedly on decoy trigger: %v", err)
	default:
	}

	var loaded *host.Manifest
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		loaded, err = host.LoadManifest(id)
		if err == nil && loaded.DecoyUsed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if loaded == nil || !loaded.DecoyUsed || loaded.DecoyDetail != "decoy aws, sent to sts.amazonaws.com" {
		t.Fatalf("manifest decoy state = (%v, %q), want (true, %q)", loaded.DecoyUsed, loaded.DecoyDetail, "decoy aws, sent to sts.amazonaws.com")
	}

	// Verify audit.jsonl has event="decoy" and zero raw decoy values.
	auditRaw, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditRaw), `"event":"decoy"`) || !strings.Contains(string(auditRaw), "decoy aws, sent to sts.amazonaws.com") {
		t.Fatalf("audit.jsonl missing decoy line:\n%s", auditRaw)
	}
	for _, d := range decoys1 {
		for _, v := range d.Values {
			if strings.Contains(string(auditRaw), v) {
				t.Fatalf("raw decoy value leaked into audit.jsonl")
			}
		}
	}

	// Verify the watch event stream records Detail so `events` shows the decoy
	// name and destination instead of falling back to generic "secret misuse".
	// The supervisor records the watch event after it saves the manifest, so
	// wait for it as for the manifest above.
	var watchEvs []api.WatchEvent
	foundWatch := false
	for deadline := time.Now().Add(5 * time.Second); !foundWatch && time.Now().Before(deadline); {
		watchEvs, err = host.ReadWatchEvents(id, 20)
		if err != nil {
			t.Fatalf("ReadWatchEvents: %v", err)
		}
		for _, we := range watchEvs {
			if we.Event == api.EventSecretMisuse {
				if we.Detail != "decoy aws, sent to sts.amazonaws.com" || we.Reason != "decoy aws, sent to sts.amazonaws.com" {
					t.Fatalf("secret_misuse watch event = %+v, want Detail and Reason %q", we, "decoy aws, sent to sts.amazonaws.com")
				}
				foundWatch = true
			}
		}
		if !foundWatch {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if !foundWatch {
		t.Fatalf("missing %s watch event in %+v", api.EventSecretMisuse, watchEvs)
	}

	// Stop the first start cleanly and verify a second start generates fresh values.
	_ = sb.Kill()
	if err := <-runErr; err != nil {
		t.Fatalf("RunWith first start: %v", err)
	}

	// Reset status to starting before second cold start.
	m2, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m2.Status.State = host.StateStarting
	m2.Run.AgentPID = 0
	if err := m2.Save(); err != nil {
		t.Fatal(err)
	}

	var egressArgs2 egress.StartArgs
	sb2 := newFakeSandbox(t)
	runErr2 := make(chan error, 1)
	go func() {
		runErr2 <- supervisor.RunWith(id, sb2, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			DiskUsageFunc:    abundantTestDiskUsage,
			EgressStarter: startInProcessEgress(t, func(a egress.StartArgs) {
				argsMu.Lock()
				a.Decoys = cloneDecoyTripwires(a.Decoys)
				egressArgs2 = a
				argsMu.Unlock()
			}),
		})
	}()
	_, startReq2 := startFakeGuestCapturingStart(t, sb2)
	waitForStartedManifest(t, id)
	_ = sb2.Kill()
	if err := <-runErr2; err != nil {
		t.Fatalf("RunWith second start: %v", err)
	}
	if len(startReq2.DecoyFiles) < 2 || startReq2.DecoyFiles[0].Content == startReq.DecoyFiles[0].Content {
		t.Fatalf("second start must generate fresh decoy values")
	}
	argsMu.Lock()
	defer argsMu.Unlock()
	if len(egressArgs2.Decoys) < 2 || egressArgs2.Decoys[0].Values[0] == decoys1[0].Values[0] {
		t.Fatalf("second start egress tripwires must be fresh")
	}
}

func TestSupervisorDecoysDisabledWritesNone(t *testing.T) {
	tmp := testhome.TempDir(t, "dn")
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	id := "decoyoff1"
	seedWalledManifest(t, id, "claude")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	f := false
	m.Wall.Decoys = &f
	m.Layers = []api.Layer{{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Decoys: &f}}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	var (
		argsMu     sync.Mutex
		egressArgs egress.StartArgs
	)
	sb := newFakeSandbox(t)
	runErr := make(chan error, 1)
	go func() {
		runErr <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			DiskUsageFunc:    abundantTestDiskUsage,
			EgressStarter: startInProcessEgress(t, func(a egress.StartArgs) {
				argsMu.Lock()
				egressArgs = a
				argsMu.Unlock()
			}),
		})
	}()
	_, startReq := startFakeGuestCapturingStart(t, sb)
	waitForStartedManifest(t, id)
	_ = sb.Kill()
	if err := <-runErr; err != nil {
		t.Fatalf("RunWith: %v", err)
	}
	if len(startReq.DecoyFiles) != 0 {
		t.Fatalf("expected no decoy files when decoys=false, got %d", len(startReq.DecoyFiles))
	}
	argsMu.Lock()
	defer argsMu.Unlock()
	if len(egressArgs.Decoys) != 0 {
		t.Fatalf("expected no egress decoy tripwires when decoys=false, got %d", len(egressArgs.Decoys))
	}
}

func waitForStartedManifest(t *testing.T, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m, err := host.LoadManifest(id); err == nil && m.Run.AgentPID > 0 && m.Status.State != host.StateStarting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for supervisor %s to finish start", id)
}
