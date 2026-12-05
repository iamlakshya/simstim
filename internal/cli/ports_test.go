package cli

import (
	"context"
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

func TestPortsOpenReusesActiveForward(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	origOpen := openBrowser
	origPorts := sessionPorts
	t.Cleanup(func() {
		openBrowser = origOpen
		sessionPorts = origPorts
	})
	var opened []string
	openBrowser = func(_ context.Context, rawURL string) error {
		opened = append(opened, rawURL)
		return nil
	}

	// Register an active forward on a fallback local port (simulating an
	// active attach that picked a free local port when 3000 was busy).
	release := client.RegisterActiveForward("box", id, 3000, 45999)
	defer release()

	out := okSaid(t, "ports", "box/web", "--open", "3000")
	wantURL := "http://" + id + ".localhost:45999"
	if len(opened) != 1 || opened[0] != wantURL {
		t.Fatalf("opened = %v, want [%q]", opened, wantURL)
	}
	if !strings.Contains(out, "Opened "+wantURL) || !strings.Contains(out, "box:3000") {
		t.Errorf("stderr = %q, want Opened %s (forwarding box:3000)", out, wantURL)
	}
	// Reusing an active forward must not start a duplicate ssh -L process.
	if _, err := os.Stat(filepath.Join(th.h.Home, "ssh.log")); err == nil {
		t.Errorf("expected no ssh forward when reusing active forward")
	}
}

func TestPortsOpenStartsForwardWhenNoneActive(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	// Occupy a local TCP port to verify busy-port fallback during ports --open.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port

	origOpen, origPorts, origWait := openBrowser, sessionPorts, portsWaitForwardReady
	t.Cleanup(func() {
		openBrowser, sessionPorts, portsWaitForwardReady = origOpen, origPorts, origWait
	})
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) {
		return []client.Port{{Port: busyPort, Address: "127.0.0.1"}}, nil
	}
	var opened []string
	openBrowser = func(_ context.Context, rawURL string) error {
		opened = append(opened, rawURL)
		return nil
	}

	out := okSaid(t, "ports", "box/web", "--open", strconv.Itoa(busyPort))
	wantPrefix := "http://" + id + ".localhost:"
	if len(opened) != 1 || !strings.HasPrefix(opened[0], wantPrefix) {
		t.Fatalf("opened = %v, want prefix %q", opened, wantPrefix)
	}
	chosenStr := strings.TrimPrefix(opened[0], wantPrefix)
	chosenPort, err := strconv.Atoi(chosenStr)
	if err != nil || chosenPort < 1 || chosenPort == busyPort {
		t.Fatalf("expected free fallback local port != %d, got %q", busyPort, opened[0])
	}
	if !strings.Contains(out, "Forwarding "+opened[0]+" → box:"+strconv.Itoa(busyPort)) ||
		!strings.Contains(out, "(port "+strconv.Itoa(busyPort)+" was busy)") ||
		!strings.Contains(out, "Opened "+opened[0]) {
		t.Errorf("stderr = %q", out)
	}
	log, _ := os.ReadFile(filepath.Join(th.h.Home, "ssh.log"))
	if !strings.Contains(string(log), "-L 127.0.0.1:"+chosenStr+":127.0.0.1:"+strconv.Itoa(busyPort)) {
		t.Errorf("ssh.log = %q", string(log))
	}
}

func TestPortsOpenWalledSessionGrantsAndRevokes(t *testing.T) {
	th := newTestHost(t)
	s, err := host.New(host.NewArgs{
		Name: "walled-open",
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

	origOpen, origPorts := openBrowser, sessionPorts
	t.Cleanup(func() {
		openBrowser, sessionPorts = origOpen, origPorts
	})
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) {
		return []client.Port{{Port: port, Address: "127.0.0.1", Claimed: true}}, nil
	}
	var opened []string
	openBrowser = func(_ context.Context, rawURL string) error {
		opened = append(opened, rawURL)
		return nil
	}

	out := okSaid(t, "ports", "box/walled-open", "--open", strconv.Itoa(port))
	wantSock := paths.PortSocket(s.ID, port)
	if len(opened) != 1 || !strings.HasPrefix(opened[0], "http://"+s.ID+".localhost:") {
		t.Fatalf("opened = %v, want http://%s.localhost:<port>", opened, s.ID)
	}
	if !strings.Contains(out, "Opened "+opened[0]) {
		t.Errorf("stderr = %q", out)
	}
	log, _ := os.ReadFile(filepath.Join(th.h.Home, "ssh.log"))
	if !strings.Contains(string(log), ":"+wantSock) {
		t.Errorf("ssh.log did not forward Unix socket %s:\n%s", wantSock, log)
	}
	if _, err := os.Stat(wantSock); !os.IsNotExist(err) {
		t.Fatalf("walled port socket %s was not revoked on exit: %v", wantSock, err)
	}
}

func TestPortsOpenErrors(t *testing.T) {
	th := newTestHost(t)
	newSession(t, "web", "sleep", "60")

	origPorts := sessionPorts
	t.Cleanup(func() { sessionPorts = origPorts })

	// Bad port values fail with exit code 2 and a Try: line.
	for _, bad := range []string{"abc", "0", "70000", "8080:3000"} {
		got, code := lineErr(t, "ports", "box/web", "--open", bad)
		if code != 2 || !strings.Contains(got, "not a valid port number") || !strings.Contains(got, "Try: ") {
			t.Errorf("--open %q = exit %d:\n%s", bad, code, got)
		}
	}

	// --open conflicts with --json.
	got, code := lineErr(t, "ports", "box/web", "--open", "3000", "--json")
	if code != 2 || !strings.Contains(got, "--open cannot be combined with --json") {
		t.Errorf("--open --json = exit %d:\n%s", code, got)
	}

	// No listening ports fails cleanly.
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) { return nil, nil }
	got, code = lineErr(t, "ports", "box/web", "--open", "3000")
	if code == 0 || !strings.Contains(got, "listens on no TCP ports yet") {
		t.Errorf("--open with no ports = exit %d:\n%s", code, got)
	}

	// Listening on a different port fails with exit 3 and lists listening ports.
	sessionPorts = func(context.Context, *client.Conn, string) ([]client.Port, error) {
		return []client.Port{{Port: 5173, Address: "127.0.0.1"}}, nil
	}
	got, code = lineErr(t, "ports", "box/web", "--open", "3000")
	if code != 3 || !strings.Contains(got, "port 3000 is not listening") || !strings.Contains(got, "listening: 5173") {
		t.Errorf("--open wrong port = exit %d:\n%s", code, got)
	}

	// Non-SSH host fails with needs_ssh.
	th.ch.SSH = ""
	if err := saveHost(context.Background(), th.ch); err != nil {
		t.Fatal(err)
	}
	got, code = lineErr(t, "ports", "box/web", "--open", "5173")
	if code == 0 || !strings.Contains(got, "forward needs SSH") {
		t.Errorf("--open non-SSH = exit %d:\n%s", code, got)
	}
}

func TestConfigCheckValidatesSessionsForwardPorts(t *testing.T) {
	newTestHost(t)

	for _, valid := range []string{"attached", "off"} {
		writeSettings(t, "[sessions]\nforward_ports = \""+valid+"\"\n")
		out, errOut, code := mainRun(t, "config", "check")
		if code != 0 {
			t.Fatalf("config check forward_ports=%q exited %d:\nout=%s\nerr=%s", valid, code, out, errOut)
		}
	}

	writeSettings(t, "[sessions]\nforward_ports = \"always\"\n")
	out, errOut, code := mainRun(t, "config", "check")
	combined := out + errOut
	if code == 0 || !strings.Contains(combined, `sessions.forward_ports must be "attached" or "off"`) {
		t.Fatalf("config check invalid forward_ports exited %d:\n%s", code, combined)
	}
	_ = brand.Name
}

func TestRunForwardAndOpenCancelDuringWaitSkipsBrowser(t *testing.T) {
	th := newTestHost(t)
	// Fake ssh script that stays alive for the forward until killed by context cancel.
	th.h.Script("ssh", `case " $* " in
*" -G "*) exit 0;;
*" -N "*) sleep 30; exit 0;;
esac
exit 0
`)

	origOpen, origWait := openBrowser, portsWaitForwardReady
	t.Cleanup(func() {
		openBrowser, portsWaitForwardReady = origOpen, origWait
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	portsWaitForwardReady = func(wctx context.Context, _ int, _ <-chan error) (bool, error) {
		cancel()
		<-wctx.Done()
		return false, nil
	}
	browserCalled := false
	openBrowser = func(context.Context, string) error {
		browserCalled = true
		return nil
	}

	plan := forwardPlan{
		host:      th.ch,
		sessionID: "abcd2345",
		pairs:     []client.ForwardPair{{Local: 45888, RemoteHost: "127.0.0.1", Remote: 3000}},
	}
	err := runForwardAndOpen(ctx, plan, "http://abcd2345.localhost:45888")
	if err != nil {
		t.Fatalf("runForwardAndOpen on cancel = %v, want nil", err)
	}
	if browserCalled {
		t.Fatal("openBrowser was called after context was cancelled")
	}
	if _, ok := client.LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("active forward marker remained after cancelled runForwardAndOpen")
	}
}
