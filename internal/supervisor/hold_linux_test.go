//go:build linux

package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// TestSupervisorProcessWallHoldAndApprovalLive runs a real bubblewrap process
// wall with curl reaching unknown hosts under network.unknown = "ask":
//  1. Live hold -> policy.ls sees held request -> hold.answer ("session") wakes
//     curl within the hold with HTTP 200.
//  2. Hold timeout -> curl receives HTTP 403 "waits for an answer", held request
//     stays open with 0 waiters -> policy.add allows -> next curl passes.
func TestSupervisorProcessWallHoldAndApprovalLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable on this host: %s (%s)", probe.Reason, probe.Fix)
	}
	if !hasSandboxTool("curl") {
		t.Skip("curl not installed on this host")
	}

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	img, _ := seedSupervisorTestImage(t)

	helperBin := buildTestHelper(t, ctx, tmp)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "live-up:%s", r.URL.Path)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	wsHost := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}

	makeStarter := func() func(context.Context, string, egress.StartArgs, egress.AuditSink) (*egress.Client, func(), error) {
		return func(initCtx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
			supConn, egConn := net.Pipe()
			ap, err := egress.NewAddressPolicyWithHosts(nil)
			if err != nil {
				return nil, nil, err
			}
			sd := &egress.SafeDialer{
				Addrs:    ap,
				Resolver: staticIPResolver{addr: netip.MustParseAddr("198.51.100.20")},
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dctx, network, upAddr)
				},
			}
			egCtx, egCancel := context.WithCancel(context.WithoutCancel(initCtx))
			egDone := make(chan error, 1)
			go func() {
				egDone <- egress.RunOnConn(egCtx, id, egConn, &egress.ServerOptions{
					Addrs:  ap,
					Dialer: sd,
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
	}

	startWalled := func(id, holdDur string) (*bufio.Reader, *proto.Writer) {
		t.Helper()
		now := time.Now().UTC()
		policyTOML := fmt.Sprintf("session = %q\n[sandbox]\npreset = \"locked\"\n[network]\nunknown = \"ask\"\nhold = %q\nask_open = \"5m\"\n", id, holdDur)
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "hold-proj",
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
				"http_proxy=" + process.GuestProxyURL,
				"https_proxy=" + process.GuestProxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1",
			},
			Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
			Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
			Status: host.Status{State: host.StateStarting, Since: now},
			Image:  img,
			Wall: &host.WallRecord{
				Level:          "process",
				Driver:         process.DriverName,
				Version:        probe.Version,
				Preset:         "locked",
				Unknown:        "ask",
				Hold:           holdDur,
				AskOpen:        "5m",
				PolicyTOML:     policyTOML,
				WorkspaceHost:  wsHost,
				WorkspaceGuest: "/work/proj",
				At:             now,
			},
		}
		if err := m.Save(); err != nil {
			t.Fatalf("save manifest: %v", err)
		}
		sb := NewProcessSandbox(id, helperBin, m)
		supDone := make(chan error, 1)
		go func() {
			supDone <- runTestSupervisor(id, sb, Options{
				HeartbeatTimeout: 10 * time.Second,
				TickInterval:     100 * time.Millisecond,
				StopGrace:        3 * time.Second,
				EgressStarter:    makeStarter(),
			})
		}()

		var conn net.Conn
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var derr error
			conn, derr = net.DialTimeout("unix", paths.Socket(id), time.Second)
			if derr == nil {
				if lm, lerr := host.LoadManifest(id); lerr == nil && lm.Status.State != host.StateStarting {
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
			t.Fatalf("supervisor socket %s did not become ready", paths.Socket(id))
		}
		r := bufio.NewReader(conn)
		w := proto.NewWriter(conn)
		if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "bridge"}); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
			t.Fatalf("read hello: %v (%v)", f, err)
		}
		t.Cleanup(func() {
			_ = w.WriteJSON(proto.TRequest, proto.Request{ID: 999, Op: "kill"})
			_ = conn.Close()
			select {
			case <-supDone:
			case <-time.After(10 * time.Second):
				t.Errorf("supervisor %s did not exit in cleanup", id)
			}
		})
		return r, w
	}

	callOp := func(r *bufio.Reader, w *proto.Writer, reqID uint64, op string, args any) proto.Response {
		t.Helper()
		var raw json.RawMessage
		if args != nil {
			raw, _ = json.Marshal(args)
		}
		if err := w.WriteJSON(proto.TRequest, proto.Request{ID: reqID, Op: op, Args: raw}); err != nil {
			t.Fatalf("write %s: %v", op, err)
		}
		f, err := proto.Read(r)
		if err != nil || f.Type != proto.TResponse {
			t.Fatalf("read %s: %v (%v)", op, f, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("decode %s: %v", op, err)
		}
		return resp
	}

	sendCmd := func(r *bufio.Reader, w *proto.Writer, reqID uint64, line string) {
		t.Helper()
		resp := callOp(r, w, reqID, "send", map[string]any{"text": line, "enter": true})
		if !resp.OK {
			t.Fatalf("send %q failed: %+v", line, resp.Error)
		}
	}

	waitShellReady := func(r *bufio.Reader, w *proto.Writer, reqID uint64, tag string) {
		t.Helper()
		readyFile := filepath.Join(wsHost, "ready-"+tag)
		sendCmd(r, w, reqID, "echo OK > /work/proj/ready-"+tag)
		dl := time.Now().Add(10 * time.Second)
		for time.Now().Before(dl) {
			if b, err := os.ReadFile(readyFile); err == nil && strings.Contains(string(b), "OK") {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("shell inside bwrap did not become ready for %s", tag)
	}

	// 1. Live hold + answer within hold -> curl succeeds on first try.
	id1 := "hld12345"
	r1, w1 := startWalled(id1, "10s")
	waitShellReady(r1, w1, 100, "1")
	outFile1 := filepath.Join(wsHost, "curl1.out")
	sendCmd(r1, w1, 1, "curl -sS --max-time 8 http://live-hold.example/ok > /work/proj/curl1.out 2>&1; echo DONE1 >> /work/proj/curl1.out")

	var holdID1 string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		cur, err := host.LoadManifest(id1)
		if err == nil && len(cur.Held) == 1 && cur.Held[0] == "live-hold.example:80" && cur.Status.Source == api.NetworkSource {
			lsResp1 := callOp(r1, w1, 20, "policy.ls", api.PolicyListArgs{ID: id1})
			if lsResp1.OK {
				var snap1 api.PolicySnapshot
				if json.Unmarshal(lsResp1.Result, &snap1) == nil && len(snap1.Held) == 1 {
					holdID1 = snap1.Held[0].ID
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if holdID1 == "" {
		b1, _ := os.ReadFile(outFile1)
		cur, _ := host.LoadManifest(id1)
		t.Fatalf("timed out waiting for bubblewrap curl hold on live-hold.example; curl1.out=%q manifest=%+v", string(b1), cur)
	}

	ansResp := callOp(r1, w1, 2, "hold.answer", api.HoldAnswerArgs{ID: id1, HoldID: holdID1, Action: "session"})
	if !ansResp.OK {
		t.Fatalf("hold.answer failed: %+v", ansResp.Error)
	}

	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(outFile1)
		if err == nil && strings.Contains(string(b), "DONE1") {
			if !strings.Contains(string(b), "live-up:/ok") {
				t.Fatalf("curl1 output = %q, want live-up:/ok", string(b))
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if b, _ := os.ReadFile(outFile1); !strings.Contains(string(b), "live-up:/ok") {
		t.Fatalf("curl1 did not succeed after hold.answer; out=%q", string(b))
	}

	// 2. Short hold (1s) expires -> curl gets 403 "waits for an answer", held
	// request stays open -> policy.add allows -> retry curl succeeds.
	id2 := "hld67890"
	r2, w2 := startWalled(id2, "1s")
	waitShellReady(r2, w2, 200, "2")
	outFile2a := filepath.Join(wsHost, "curl2a.out")
	outFile2b := filepath.Join(wsHost, "curl2b.out")
	sendCmd(r2, w2, 3, "curl -sS -i --max-time 6 http://timeout-hold.example/retry > /work/proj/curl2a.out 2>&1; echo DONE2A >> /work/proj/curl2a.out")

	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(outFile2a)
		if err == nil && strings.Contains(string(b), "DONE2A") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	b2a, _ := os.ReadFile(outFile2a)
	if !strings.Contains(string(b2a), "403") || !strings.Contains(string(b2a), "waits for an answer") {
		t.Fatalf("expired curl output = %q, want 403 waits for an answer", string(b2a))
	}

	// Held request must still be open with 0 waiters.
	lsResp := callOp(r2, w2, 4, "policy.ls", api.PolicyListArgs{ID: id2})
	if !lsResp.OK {
		t.Fatalf("policy.ls failed: %+v", lsResp.Error)
	}
	var snap2 api.PolicySnapshot
	if err := json.Unmarshal(lsResp.Result, &snap2); err != nil {
		t.Fatalf("decode policy.ls: %v", err)
	}
	if len(snap2.Held) != 1 || snap2.Held[0].Host != "timeout-hold.example" || snap2.Held[0].Waiting != 0 {
		t.Fatalf("expected open 0-waiter hold for timeout-hold.example, got %+v", snap2.Held)
	}

	// Allow via policy.add -> next curl passes!
	addResp := callOp(r2, w2, 5, "policy.add", api.PolicyAddArgs{ID: id2, Action: "allow", Target: "timeout-hold.example:80"})
	if !addResp.OK {
		t.Fatalf("policy.add failed: %+v", addResp.Error)
	}
	sendCmd(r2, w2, 6, "curl -sS --max-time 6 http://timeout-hold.example/retry > /work/proj/curl2b.out 2>&1; echo DONE2B >> /work/proj/curl2b.out")
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(outFile2b)
		if err == nil && strings.Contains(string(b), "DONE2B") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if b2b, _ := os.ReadFile(outFile2b); !strings.Contains(string(b2b), "live-up:/retry") {
		t.Fatalf("retry curl after policy.add = %q, want live-up:/retry", string(b2b))
	}
}
