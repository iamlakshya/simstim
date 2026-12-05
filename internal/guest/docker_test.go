//go:build unix

package guest

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestFindDockerd(t *testing.T) {
	dir := t.TempDir()
	nonExec := filepath.Join(dir, "nonexec")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	execBin := filepath.Join(dir, "dockerd")
	if err := os.WriteFile(execBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := findDockerd(dir, nonExec, execBin); got != execBin {
		t.Fatalf("findDockerd = %q, want %q", got, execBin)
	}
	if got := findDockerd(dir, nonExec, filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("findDockerd(missing) = %q, want empty", got)
	}
}

func TestDockerLazyActivator(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required for fake dockerd test")
	}
	dir := t.TempDir()
	startedFlag := filepath.Join(dir, "started")
	fakeDockerd := filepath.Join(dir, "fake-dockerd")
	script := "#!" + py + "\n" + `
import http.server, os, signal, socketserver, sys

sock = ""
for arg in sys.argv[1:]:
    if arg.startswith("--host=unix://"):
        sock = arg[len("--host=unix://"):]
if not sock:
    sys.exit(2)
with open(` + `"` + startedFlag + `"` + `, "a") as f:
    f.write("started\n")

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ServerVersion":"fake-dockerd-1.0"}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True

if os.path.exists(sock):
    os.unlink(sock)
srv = UnixHTTPServer(sock, Handler)
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
srv.serve_forever()
`
	if err := os.WriteFile(fakeDockerd, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pubSock := filepath.Join(dir, "docker.sock")
	mgr, err := startDockerActivator(ctx, dockerOptions{
		DockerdPath: fakeDockerd,
		PublicSock:  pubSock,
		DaemonSock:  filepath.Join(dir, "dockerd.sock"),
		DataRoot:    filepath.Join(dir, "data"),
		ExecRoot:    filepath.Join(dir, "exec"),
		PIDFile:     filepath.Join(dir, "docker.pid"),
		ProxyURL:    "http://127.0.0.1:3128",
		StartWait:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("startDockerActivator: %v", err)
	}
	defer mgr.Stop(2 * time.Second)

	// Verify lazy start: dockerd must NOT have started before first client connect.
	if _, err := os.Stat(startedFlag); !os.IsNotExist(err) {
		t.Fatal("dockerd started eagerly before first client connection")
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", pubSock)
			},
		},
		Timeout: 5 * time.Second,
	}

	// First request lazily starts fake-dockerd and succeeds.
	for i := range 2 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/info", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "fake-dockerd-1.0") {
			t.Fatalf("request %d = %d %q", i, resp.StatusCode, body)
		}
	}

	// Fake dockerd should have been started only once across both requests.
	raw, err := os.ReadFile(startedFlag)
	if err != nil {
		t.Fatalf("read startedFlag: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
		t.Errorf("dockerd started %d times, want 1", len(lines))
	}

	mgr.Stop(2 * time.Second)
	if _, err := os.Stat(pubSock); !os.IsNotExist(err) {
		t.Errorf("public socket left behind after Stop: %v", err)
	}
}

func writeFakeDockerdScript(t *testing.T, dir string) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required for fake dockerd test")
	}
	fakeDockerd := filepath.Join(dir, "fake-dockerd")
	script := "#!" + py + "\n" + `
import os, signal, socket, sys, time

sock = ""
for arg in sys.argv[1:]:
    if arg.startswith("--host=unix://"):
        sock = arg[len("--host=unix://"):]
if not sock:
    sys.exit(2)
if os.path.exists(sock):
    os.unlink(sock)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock)
s.listen(8)
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
conns = []
while True:
    c, _ = s.accept()
    conns.append(c)
`
	if err := os.WriteFile(fakeDockerd, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return fakeDockerd
}

func TestDockerStopUnblocksIdleClientAndTracksPID(t *testing.T) {
	var nilMgr *dockerManager
	if nilMgr.isManagedPID(123) {
		t.Fatal("nil dockerManager.isManagedPID = true, want false")
	}

	dir := testhome.TempDir(t, "dk") // short: holds docker.sock (macOS allows 104 bytes)
	fakeDockerd := writeFakeDockerdScript(t, dir)
	pubSock := filepath.Join(dir, "docker.sock")

	// Start with context.Background() just like runMicroVMInit in production.
	mgr, err := startDockerActivator(context.Background(), dockerOptions{
		DockerdPath: fakeDockerd,
		PublicSock:  pubSock,
		DaemonSock:  filepath.Join(dir, "dockerd.sock"),
		DataRoot:    filepath.Join(dir, "data"),
		ExecRoot:    filepath.Join(dir, "exec"),
		PIDFile:     filepath.Join(dir, "docker.pid"),
		StartWait:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("startDockerActivator: %v", err)
	}

	// Open a client connection and keep it completely idle (neither writing
	// nor closing its write half).
	idleConn, err := net.DialTimeout("unix", pubSock, 2*time.Second)
	if err != nil {
		mgr.Stop(200 * time.Millisecond)
		t.Fatalf("dial idle client: %v", err)
	}
	defer idleConn.Close()

	// Wait until fake dockerd has started and its PID is tracked.
	deadline := time.Now().Add(5 * time.Second)
	var trackedPID int
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		trackedPID = mgr.pid
		mgr.mu.Unlock()
		if trackedPID > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if trackedPID <= 0 || !mgr.isManagedPID(trackedPID) {
		mgr.Stop(200 * time.Millisecond)
		t.Fatalf("dockerd PID not tracked: pid=%d isManaged=%v", trackedPID, mgr.isManagedPID(trackedPID))
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		mgr.Stop(200 * time.Millisecond)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("dockerManager.Stop hung with an idle client connection")
	}
	if mgr.isManagedPID(trackedPID) {
		t.Fatalf("dockerd PID %d still tracked after Stop", trackedPID)
	}
}

func TestDockerContextCancelExitsAcceptLoop(t *testing.T) {
	dir := testhome.TempDir(t, "dk") // short: holds docker.sock (macOS allows 104 bytes)
	fakeDockerd := filepath.Join(dir, "dockerd")
	if err := os.WriteFile(fakeDockerd, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pubSock := filepath.Join(dir, "docker.sock")

	ctx, cancel := context.WithCancel(context.Background())
	mgr, err := startDockerActivator(ctx, dockerOptions{
		DockerdPath: fakeDockerd,
		PublicSock:  pubSock,
		DaemonSock:  filepath.Join(dir, "dockerd.sock"),
		DataRoot:    filepath.Join(dir, "data"),
		ExecRoot:    filepath.Join(dir, "exec"),
		PIDFile:     filepath.Join(dir, "docker.pid"),
	})
	if err != nil {
		t.Fatalf("startDockerActivator: %v", err)
	}
	cancel()

	done := make(chan struct{})
	go func() {
		mgr.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dockerManager.acceptLoop did not exit on ctx cancellation")
	}
}

func TestDockerManagerRejectsExcessConnections(t *testing.T) {
	dir := testhome.TempDir(t, "dk")
	fakeDockerd := writeFakeDockerdScript(t, dir)
	pubSock := filepath.Join(dir, "docker.sock")

	mgr, err := startDockerActivator(context.Background(), dockerOptions{
		DockerdPath: fakeDockerd,
		PublicSock:  pubSock,
		DaemonSock:  filepath.Join(dir, "dockerd.sock"),
		DataRoot:    filepath.Join(dir, "data"),
		ExecRoot:    filepath.Join(dir, "exec"),
		PIDFile:     filepath.Join(dir, "docker.pid"),
		StartWait:   5 * time.Second,
		MaxConns:    2,
	})
	if err != nil {
		t.Fatalf("startDockerActivator: %v", err)
	}
	defer mgr.Stop(200 * time.Millisecond)

	c1, err := net.DialTimeout("unix", pubSock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("unix", pubSock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Wait until both slots are occupied.
	deadline := time.Now().Add(3 * time.Second)
	for len(mgr.sem) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(mgr.sem) != 2 {
		t.Fatalf("active docker conn slots = %d, want 2", len(mgr.sem))
	}

	c3, err := net.DialTimeout("unix", pubSock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	if _, rerr := c3.Read(buf[:]); rerr == nil {
		t.Fatal("expected excess docker socket connection to be rejected and closed")
	}
}
