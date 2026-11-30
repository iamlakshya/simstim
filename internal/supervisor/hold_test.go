package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
)

type holdTestResolver []netip.Addr

func (r holdTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func supervisorPolicyRequest(t *testing.T, r *bufio.Reader, w *proto.Writer, reqID uint64, op string, args any) proto.Response {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		raw = b
	}
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: reqID, Op: op, Args: raw}); err != nil {
		t.Fatalf("write %s: %v", op, err)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TResponse {
		t.Fatalf("read %s response: frame=%v err=%v", op, f, err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("decode %s response: %v", op, err)
	}
	return resp
}

func TestSupervisorHoldNeedsInputAlertsAndPolicyOps(t *testing.T) {
	hosttest.New(t)

	// Record alert events written by the host dispatcher.
	alertLog := filepath.Join(t.TempDir(), "alerts.jsonl")
	alertCfg := `events = ["needs_input", "egress_blocked"]
[[destination]]
type = "command"
run = "cat >> ` + alertLog + `"
`
	if err := os.MkdirAll(filepath.Dir(paths.AlertsConfig()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.AlertsConfig(), []byte(alertCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("up-ok:" + r.URL.Path))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	id := host.NewID()
	seedWalledManifest(t, id, "claude")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Wall.Preset = "locked"
	m.Wall.Unknown = "ask"
	m.Wall.Hold = "30s"
	m.Wall.AskOpen = "5m"
	m.Wall.Profile = "web"
	m.Wall.Repo = "github.com/acme/app"
	m.Wall.PolicyTOML = `session = "test-` + id + `"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "30s"
ask_open = "5m"
`
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	starter := func(ctx context.Context, sid string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		supConn, egConn := net.Pipe()
		ap, err := egress.NewAddressPolicyWithHosts(nil)
		if err != nil {
			return nil, nil, err
		}
		sd := &egress.SafeDialer{
			Addrs:    ap,
			Resolver: holdTestResolver{netip.MustParseAddr("93.184.216.34")},
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, network, upAddr)
			},
		}
		egCtx, egCancel := context.WithCancel(context.WithoutCancel(ctx))
		egDone := make(chan error, 1)
		go func() {
			egDone <- egress.RunOnConn(egCtx, sid, egConn, &egress.ServerOptions{
				Addrs:      ap,
				Dialer:     sd,
				SNITimeout: 2 * time.Second,
			})
		}()
		cl, err := egress.NewClient(ctx, supConn, args, sink)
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

	sb := newFakeSandbox(t)
	_ = runSupervisorBG(t, id, sb, supervisor.Options{
		TickInterval:  50 * time.Millisecond,
		EgressStarter: starter,
	})
	guestSess, ctlW := startFakeGuestLink(t, sb)

	hosttest.Eventually(t, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, 3*time.Second)
		return err == nil
	})

	// Open an explicit egress flow from the guest to an unknown host -> triggers hold.
	flowResult := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), hosttest.DefaultWaitTimeout)
		defer cancel()
		st, err := guestSess.Open(ctx, link.KindEgress, egress.StreamHeader{Via: "explicit"})
		if err != nil {
			flowResult <- "open-err:" + err.Error()
			return
		}
		defer func() { _ = st.Close() }()
		_ = st.SetDeadline(time.Now().Add(hosttest.DefaultWaitTimeout))
		_, _ = io.WriteString(st, "CONNECT ask-sup.example:8443 HTTP/1.1\r\nHost: ask-sup.example:8443\r\n\r\n")
		br := bufio.NewReader(st)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			flowResult <- "read-err:" + err.Error()
			return
		}
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			flowResult <- "status:" + resp.Status + ":" + string(b)
			return
		}
		_ = resp.Body.Close()
		_, _ = io.WriteString(st, "GET /sup HTTP/1.1\r\nHost: ask-sup.example\r\nConnection: close\r\n\r\n")
		b, _ := io.ReadAll(st)
		flowResult <- "ok:" + string(b)
	}()

	// Manifest must show trusted needs_input with source="network", reason="wants ask-sup.example:8443", Held=["ask-sup.example:8443"].
	hosttest.Eventually(t, "manifest held state", func() bool {
		cur, err := host.LoadManifest(id)
		return err == nil &&
			cur.Status.State == host.StateNeedsInput &&
			cur.Status.Source == api.NetworkSource &&
			cur.Status.Reason == "wants ask-sup.example:8443" &&
			!cur.Status.Claimed &&
			len(cur.Held) == 1 &&
			cur.Held[0] == "ask-sup.example:8443"
	})

	// A guest status claim must NOT overwrite the trusted network hold state.
	// Follow with a sentinel resize event and wait until the supervisor applies
	// it so the preceding status frame is guaranteed processed without sleeping.
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:    "status",
		Session: id,
		State:   api.StateWorking,
		Source:  "output",
		Reason:  "pretending to work",
	})
	_ = ctlW.WriteJSON(proto.TEvent, guest.Event{
		Type:    "resize",
		Session: id,
		Cols:    111,
		Rows:    33,
	})
	var cur *host.Manifest
	hosttest.Eventually(t, "guest resize sentinel processed", func() bool {
		raw, err := host.HolderRequest(id, "info", nil, 3*time.Second)
		if err != nil {
			return false
		}
		var m host.Manifest
		if json.Unmarshal(raw, &m) != nil || m.Term.Cols != 111 {
			return false
		}
		cur = &m
		return true
	})
	if cur.Status.State != host.StateNeedsInput || cur.Status.Source != api.NetworkSource || cur.Status.Claimed {
		t.Fatalf("guest claim overwrote network hold status: %+v", cur.Status)
	}

	// Dial supervisor and verify policy.ls + policy.add wakes waiting flow.
	conn, r, w := dialSupervisor(t, id)
	defer func() { _ = conn.Close() }()

	lsResp := supervisorPolicyRequest(t, r, w, 1, "policy.ls", api.PolicyListArgs{ID: id})
	if !lsResp.OK {
		t.Fatalf("policy.ls failed: %+v", lsResp.Error)
	}
	var snap api.PolicySnapshot
	if err := json.Unmarshal(lsResp.Result, &snap); err != nil {
		t.Fatalf("decode policy.ls: %v", err)
	}
	if snap.Version != 1 || snap.Revision == 0 || snap.Profile != "web" || snap.Repo != "github.com/acme/app" || len(snap.Held) != 1 {
		t.Fatalf("unexpected policy.ls snapshot: %+v", snap)
	}

	// Allow via policy.add -> wakes the waiting CONNECT flow immediately.
	addResp := supervisorPolicyRequest(t, r, w, 2, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Target: "ask-sup.example:8443",
	})
	if !addResp.OK {
		t.Fatalf("policy.add failed: %+v", addResp.Error)
	}
	select {
	case got := <-flowResult:
		if !strings.HasPrefix(got, "ok:") || !strings.Contains(got, "up-ok:/sup") {
			t.Fatalf("guest flow result after policy.add = %q", got)
		}
	case <-time.After(hosttest.DefaultWaitTimeout):
		t.Fatal("timed out waiting for guest flow to unblock after policy.add")
	}

	// Manifest Held clears and status restores.
	hosttest.Eventually(t, "manifest held cleared", func() bool {
		cur, err := host.LoadManifest(id)
		return err == nil && len(cur.Held) == 0 && cur.Status.Source != api.NetworkSource
	})

	// Second unknown host refused via policy.refuse.
	refuseResult := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), hosttest.DefaultWaitTimeout)
		defer cancel()
		st, err := guestSess.Open(ctx, link.KindEgress, egress.StreamHeader{Via: "explicit"})
		if err != nil {
			refuseResult <- "open-err:" + err.Error()
			return
		}
		defer func() { _ = st.Close() }()
		_ = st.SetDeadline(time.Now().Add(hosttest.DefaultWaitTimeout))
		_, _ = io.WriteString(st, "CONNECT refuse-sup.example:8443 HTTP/1.1\r\nHost: refuse-sup.example:8443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(st), &http.Request{Method: http.MethodConnect})
		if err != nil {
			refuseResult <- "read-err:" + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		refuseResult <- resp.Status + ":" + strings.TrimSpace(string(b))
	}()

	hosttest.Eventually(t, "second hold open", func() bool {
		cur, err := host.LoadManifest(id)
		return err == nil && len(cur.Held) == 1 && cur.Held[0] == "refuse-sup.example:8443"
	})
	lsResp2 := supervisorPolicyRequest(t, r, w, 3, "policy.ls", api.PolicyListArgs{ID: id})
	if !lsResp2.OK {
		t.Fatalf("second policy.ls failed: %+v", lsResp2.Error)
	}
	var snap2 api.PolicySnapshot
	if err := json.Unmarshal(lsResp2.Result, &snap2); err != nil || len(snap2.Held) != 1 {
		t.Fatalf("second policy.ls snapshot = %+v (%v)", snap2, err)
	}

	refResp := supervisorPolicyRequest(t, r, w, 4, "policy.refuse", api.PolicyRefuseArgs{ID: id, HoldID: snap2.Held[0].ID})
	if !refResp.OK {
		t.Fatalf("policy.refuse failed: %+v", refResp.Error)
	}
	select {
	case got := <-refuseResult:
		if !strings.Contains(got, "403") || !strings.Contains(got, "is not allowed") {
			t.Fatalf("refused guest flow got %q, want 403 is not allowed", got)
		}
	case <-time.After(hosttest.DefaultWaitTimeout):
		t.Fatal("timed out waiting for refused guest flow")
	}

	// Verify egress_blocked alert fired (and rate limit kept count <= 1 within 1m).
	hosttest.Eventually(t, "egress_blocked alert delivered", func() bool {
		b, err := os.ReadFile(alertLog)
		return err == nil && strings.Contains(string(b), `"event":"`+alerts.EgressBlocked+`"`)
	})
	rawAlerts, _ := os.ReadFile(alertLog)
	if count := strings.Count(string(rawAlerts), `"event":"`+alerts.EgressBlocked+`"`); count != 1 {
		t.Errorf("expected 1 rate-limited egress_blocked alert within 1m, got %d:\n%s", count, rawAlerts)
	}
}
