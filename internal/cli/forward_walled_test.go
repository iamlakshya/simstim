package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestForwardWalledSession(t *testing.T) {
	th := newTestHost(t)
	s, err := host.New(host.NewArgs{
		Name: "walled-web",
		Cwd:  "~",
		Wall: "plain",
		Argv: []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("new walled session: %v", err)
	}

	// Open a real TCP listener in the test process and also grant port 3000 so
	// `ports` shows a granted port, then test `ports` output and `forward`.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	// Named port forward on a walled session grants a Unix socket, passes
	// -L 127.0.0.1:<local>:<PortSocket> to ssh, prints the browser cookie
	// notice on the first forward, and revokes the grant when ssh exits.
	out := okSaid(t, "forward", "box/walled-web", "45681:"+strconv.Itoa(port))
	wantSock := paths.PortSocket(s.ID, port)
	if !strings.Contains(out, "Forwarding http://localhost:45681 → box:") {
		t.Errorf("forward stderr missing Forwarding line:\n%s", out)
	}
	if !strings.Contains(out, "http://"+s.ID+".localhost:45681") {
		t.Errorf("first walled forward missing browser cookie notice:\n%s", out)
	}
	log, _ := os.ReadFile(filepath.Join(th.h.Home, "ssh.log"))
	if !strings.Contains(string(log), "-L 127.0.0.1:45681:"+wantSock) {
		t.Errorf("walled forward did not pass Unix socket to ssh -L:\n%s", log)
	}
	// Grant created by `forward` must be revoked once `forward` returns.
	if _, err := os.Stat(wantSock); !os.IsNotExist(err) {
		t.Fatalf("port socket %s was not removed after forward exited: %v", wantSock, err)
	}

	// A second forward on the same walled session does not repeat the notice.
	out2 := okSaid(t, "forward", "box/walled-web", "45682:"+strconv.Itoa(port))
	if strings.Contains(out2, ".localhost:") {
		t.Errorf("second walled forward repeated browser cookie notice:\n%s", out2)
	}

	// Grant directly so `ports` lists it as [granted] and `forward` without
	// ports refuses when input is off (exit code 4, forwarding nothing).
	conn, err := client.Dial(context.Background(), th.ch, false)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.GrantPort(context.Background(), s.ID, port); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.RevokePort(context.Background(), s.ID, port) })

	portsOut := ok(t, "ports", "box/walled-web")
	if !strings.Contains(portsOut, "[granted]") {
		t.Errorf("ports output missing [granted]:\n%s", portsOut)
	}
	portsJSON := okJSON(t, "ports", "box/walled-web", "--json")
	var pj struct {
		Ports []client.Port `json:"ports"`
	}
	if err := json.Unmarshal([]byte(portsJSON), &pj); err != nil || len(pj.Ports) == 0 || !pj.Ports[0].Granted {
		t.Fatalf("ports --json = %q (err=%v)", portsJSON, err)
	}

	// Omitting ports on a walled session with input off forwards none (exit 4).
	errOut, code := lineErr(t, "forward", "box/walled-web", "--no-input")
	if code != 4 || !strings.Contains(errOut, "Try: "+brand.Name+" forward box/walled-web ") {
		t.Errorf("walled forward --no-input = exit %d\n%s", code, errOut)
	}

	// Interactive prompt lists claimed/granted ports, lets Enter forward none,
	// and resolves index or port selection.
	listed := []client.Port{{Port: 3000, Address: "127.0.0.1", Process: "node", PID: 12, Claimed: true}}
	var buf bytes.Buffer
	gotNone, err := askWalledPorts(context.Background(), testPrompts("\n", &buf), th.ch, &client.Session{ID: s.ID, Name: "walled-web"}, "box/walled-web", listed)
	if err != nil || len(gotNone) != 0 || !strings.Contains(buf.String(), "No ports forwarded.") {
		t.Fatalf("askWalledPorts Enter = %v, %v\n%s", gotNone, err, buf.String())
	}
	buf.Reset()
	gotPick, err := askWalledPorts(context.Background(), testPrompts("1 8080:3000\n", &buf), th.ch, &client.Session{ID: s.ID, Name: "walled-web"}, "box/walled-web", listed)
	if err != nil || strings.Join(gotPick, ",") != "3000,8080:3000" {
		t.Fatalf("askWalledPorts pick = %v, %v", gotPick, err)
	}
}

func TestPrintPortsWalledMarkers(t *testing.T) {
	var b bytes.Buffer
	if err := printPorts(&b, []client.Port{
		{Port: 3000, Address: "127.0.0.1", PID: 10, Process: "node", Claimed: true},
		{Port: 5173, Address: "127.0.0.1", PID: 11, Process: "vite", Claimed: true, Granted: true},
		{Port: 8080, Address: "127.0.0.1", Granted: true},
	}); err != nil {
		t.Fatalf("printPorts: %v", err)
	}
	got := b.String()
	for _, want := range []string{"[claimed]", "[claimed, granted]", "- [granted]"} {
		if !strings.Contains(got, want) {
			t.Errorf("printPorts missing %q:\n%s", want, got)
		}
	}
}

func TestForwardWalledConcurrentLeasesAndRevokeWarning(t *testing.T) {
	th := newTestHost(t)
	s, err := host.New(host.NewArgs{
		Name: "walled-concurrent",
		Cwd:  "~",
		Wall: "plain",
		Argv: []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("new walled session: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ctx := context.Background()
	conn, err := client.Dial(ctx, th.ch, false)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	pair := []struct {
		lp, rp   int
		explicit bool
	}{{lp: 45683, rp: port, explicit: true}}
	plan1, err := grantWalledPairs(ctx, conn, th.ch, s.ID, pair)
	if err != nil {
		t.Fatalf("grantWalledPairs 1: %v", err)
	}
	plan2, err := grantWalledPairs(ctx, conn, th.ch, s.ID, pair)
	if err != nil {
		t.Fatalf("grantWalledPairs 2: %v", err)
	}
	if plan1.leaseID == "" || plan2.leaseID == "" || plan1.leaseID == plan2.leaseID {
		t.Fatalf("leaseIDs = (%q, %q), want distinct non-empty leases", plan1.leaseID, plan2.leaseID)
	}
	if len(plan1.ownedGrants) != 1 || len(plan2.ownedGrants) != 1 {
		t.Fatalf("ownedGrants = (%v, %v), want both to own port %d", plan1.ownedGrants, plan2.ownedGrants, port)
	}

	wantSock := paths.PortSocket(s.ID, port)
	// First forward exits: socket must remain alive for the second forward.
	revokeForwardGrants(ctx, plan1.host, plan1.sessionID, plan1.ownedGrants, plan1.leaseID)
	if _, err := os.Stat(wantSock); err != nil {
		t.Fatalf("port socket removed while second forward still held lease: %v", err)
	}

	// Second forward exits: socket is removed.
	revokeForwardGrants(ctx, plan2.host, plan2.sessionID, plan2.ownedGrants, plan2.leaseID)
	if _, err := os.Stat(wantSock); !os.IsNotExist(err) {
		t.Fatalf("port socket still exists after final forward exited: %v", err)
	}

	// Failing cleanup dial warns on stderr instead of dropping errors silently,
	// and must disable wake and helper installation.
	origDial := forwardDial
	t.Cleanup(func() { forwardDial = origDial })
	var sawWake, sawInstall bool
	forwardDial = func(dctx context.Context, _ client.Host, _ bool) (*client.Conn, error) {
		sawWake = client.WakeAllowed(dctx)
		sawInstall = client.InstallAllowed(dctx)
		return nil, errors.New("host stopped")
	}
	var errOut bytes.Buffer
	wctx := withIO(ctx, &IOStreams{ErrOut: &errOut})
	badHost := client.Host{Name: "unreachable-box", SSH: "127.0.0.1:1"}
	revokeForwardGrants(wctx, badHost, s.ID, []int{port}, "lease-warn")
	if sawWake || sawInstall {
		t.Fatalf("revokeForwardGrants dial context wake=%v install=%v, want both false", sawWake, sawInstall)
	}
	if !strings.Contains(errOut.String(), "Warning: could not revoke forwarded port(s)") ||
		!strings.Contains(errOut.String(), strconv.Itoa(port)) {
		t.Fatalf("expected revoke warning on stderr, got: %q", errOut.String())
	}

	// chooseWalledPorts bounds the ports RPC with a deadline while keeping interactive prompts unbounded.
	t.Setenv(noInputEnv, "")
	origPorts := sessionPorts
	t.Cleanup(func() { sessionPorts = origPorts })
	var portsHadDeadline bool
	sessionPorts = func(pctx context.Context, _ *client.Conn, _ string) ([]client.Port, error) {
		_, portsHadDeadline = pctx.Deadline()
		return []client.Port{{Port: 3000, Address: "127.0.0.1", Process: "node", Claimed: true}}, nil
	}
	tty := true
	ios := &IOStreams{In: strings.NewReader("\n"), Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}, InTTY: &tty, OutTTY: &tty, ErrTTY: &tty}
	cmd := RootWithIO(ios)
	cmd.SetContext(withIO(context.Background(), ios))
	picked, err := chooseWalledPorts(context.Background(), cmd, nil, th.ch, &client.Session{ID: s.ID, Name: "walled-concurrent"}, "box/walled-concurrent")
	if err != nil || len(picked) != 0 {
		t.Fatalf("chooseWalledPorts = %v, %v, want nil, nil", picked, err)
	}
	if !portsHadDeadline {
		t.Fatal("chooseWalledPorts did not set an RPC deadline on sessionPorts")
	}
}
