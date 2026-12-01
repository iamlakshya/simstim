//go:build linux

package supervisor_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// TestProcessWallExecCgroupAndPorts verifies both T0411 invariants in a real
// bubblewrap process-wall sandbox:
//  1. A TCP server started via `exec` (including a backgrounded server whose
//     shell exited, reparented to PID 1) is listed by `ports` (while wall-init's
//     internal proxy port is excluded) and reachable via `port.grant`.
//  2. The `exec`-started process runs in the exact same host cgroup as the
//     session's agent.
func TestProcessWallExecCgroupAndPorts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	probe := process.Driver{}.Probe(ctx)
	if !probe.OK {
		t.Skipf("process wall unavailable: %s (%s)", probe.Reason, probe.Fix)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	binDir := t.TempDir()
	helperBin := filepath.Join(binDir, brand.HostBinary)
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", helperBin, "../../cmd/host")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/host: %v\n%s", err, out)
	}

	th := hosttest.New(t)
	wsHost := filepath.Join(th.Home, "ep1")
	if err := os.MkdirAll(wsHost, 0o700); err != nil {
		t.Fatal(err)
	}
	seedTools := append(append([]string(nil), imagetest.CoreTools...), "python3")
	seededImg, _ := imagetest.SeedStore(t, paths.ImagesDir(), seedTools)

	const id = "pwep2345"
	const agentMarker = "T0411_AGENT_MARKER_PWEP2345"
	const execMarker = "T0411_EXEC_MARKER_PWEP2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "ep1",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 90 #" + agentMarker}},
		Cwd:       "/work/ep1",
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
		Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Image: &host.ManifestImage{
			Ref:            seededImg.Ref,
			Digest:         seededImg.Digest,
			PlatformDigest: seededImg.PlatformDigest,
			RootHash:       seededImg.RootHash,
		},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         process.DriverName,
			Version:        probe.Version,
			Preset:         string(egress.PresetLocked),
			WorkspaceHost:  wsHost,
			WorkspaceGuest: "/work/ep1",
			At:             now,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := supervisor.NewProcessSandbox(id, helperBin, m)
	supDone := make(chan error, 1)
	go func() {
		supDone <- supervisor.RunWith(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        3 * time.Second,
			EgressExe:        helperBin,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
		}
		_ = os.RemoveAll(paths.SessionDir(id))
	})

	hosttest.WaitFor(t, 15*time.Second, "process-wall supervisor working", func() bool {
		lm, lerr := host.LoadManifest(id)
		return lerr == nil && lm.Status.State != host.StateStarting
	})

	// Before starting any server, ports must be empty (wall-init's internal
	// proxy port :3128 must NOT be listed).
	rawBefore, err := host.HolderRequest(id, "ports", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("ports before exec: %v", err)
	}
	var portsBefore []api.Port
	if err := json.Unmarshal(rawBefore, &portsBefore); err != nil {
		t.Fatalf("decode portsBefore: %v", err)
	}
	if len(portsBefore) != 0 {
		t.Fatalf("ports before exec = %+v, want empty (internal proxy must be excluded)", portsBefore)
	}

	// Start a backgrounded TCP echo server via `exec` (matching `exec -- sh -c 'server &'`).
	pyServer := fmt.Sprintf(`python3 -c '
import os, socket, threading
s = socket.socket()
s.bind(("0.0.0.0", 0))
s.listen(8)
with open("/work/ep1/.exec-port.tmp", "w") as f:
    f.write(str(s.getsockname()[1]))
os.replace("/work/ep1/.exec-port.tmp", "/work/ep1/.exec-port")
def serve(c):
    with c:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
' %s >/dev/null 2>&1 &`, execMarker)
	code, execOut, execErr := runSupervisorExec(t, ctx, id, "/work/ep1", []string{"/bin/sh", "-c", pyServer})
	if code != 0 {
		t.Fatalf("supervisor exec = %d, out=%q err=%q", code, execOut, execErr)
	}

	var execPort int
	hosttest.WaitFor(t, 10*time.Second, "exec echo server port file", func() bool {
		b, rerr := os.ReadFile(filepath.Join(wsHost, ".exec-port"))
		if rerr != nil {
			return false
		}
		p, perr := strconv.Atoi(strings.TrimSpace(string(b)))
		if perr != nil || p <= 0 {
			return false
		}
		execPort = p
		return true
	})

	// Verify `ports` now sees the backgrounded exec-started server and still
	// excludes wall-init's internal :3128 proxy.
	var foundExecPort bool
	hosttest.WaitFor(t, 5*time.Second, "ports lists exec-started listener", func() bool {
		raw, perr := host.HolderRequest(id, "ports", nil, 5*time.Second)
		if perr != nil {
			return false
		}
		var list []api.Port
		if json.Unmarshal(raw, &list) != nil {
			return false
		}
		for _, p := range list {
			if p.Port == 3128 {
				t.Errorf("ports unexpectedly included internal proxy port 3128: %+v", list)
			}
			if p.Port == execPort && p.Claimed {
				foundExecPort = true
			}
		}
		return foundExecPort
	})

	// Verify granting and forwarding reaches the exec-started server.
	grantRaw, err := host.HolderRequest(id, "port.grant", map[string]int{"port": execPort}, 5*time.Second)
	if err != nil {
		t.Fatalf("port.grant(%d): %v", execPort, err)
	}
	var grantRes api.PortGrantResult
	if err := json.Unmarshal(grantRaw, &grantRes); err != nil {
		t.Fatalf("decode grantRes: %v", err)
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", grantRes.Socket)
	if err != nil {
		t.Fatalf("dial granted port socket: %v", err)
	}
	const payload = "hello-from-exec-server"
	if _, err := conn.Write([]byte(payload)); err != nil {
		_ = conn.Close()
		t.Fatalf("write port socket: %v", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != payload {
		t.Fatalf("port relay = %q (err=%v), want %q", got, err, payload)
	}

	// Verify from host /proc that the agent process and the exec-started server
	// share the exact same host cgroup.
	agentCG := findHostCgroupByCmdline(t, agentMarker)
	execCG := findHostCgroupByCmdline(t, execMarker)
	if agentCG == "" || execCG == "" {
		t.Fatalf("could not find host cgroups: agent=%q exec=%q", agentCG, execCG)
	}
	if agentCG != execCG {
		t.Fatalf("exec process cgroup mismatch: exec=%q, agent=%q", execCG, agentCG)
	}
}

type testBufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *testBufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func runSupervisorExec(t *testing.T, ctx context.Context, id, cwd string, argv []string) (int, string, string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", paths.Socket(id), 3*time.Second)
	if err != nil {
		t.Fatalf("dial supervisor: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	w := proto.NewWriter(conn)
	r := bufio.NewReaderSize(conn, 64<<10)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("hello failed: %v", err)
	}
	argsBytes, _ := json.Marshal(api.ExecArgs{ID: id, Argv: argv, Cwd: cwd, TimeoutMS: 10000})
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: api.OpExec, Args: argsBytes}); err != nil {
		t.Fatal(err)
	}
	rf, err := proto.Read(r)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("exec response failed: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("exec response error: %+v", resp.Error)
	}
	ls := link.New(&testBufConn{Conn: conn, r: r}, link.Guest, link.Options{
		Opener: link.BridgeOpener(), AllowVersionMismatch: true,
	})
	defer ls.Close()
	st, err := ls.Accept(ctx)
	if err != nil {
		t.Fatalf("accept exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()
	var out, errOut bytes.Buffer
	code, err := api.ReadExecStream(st, &out, &errOut)
	if err != nil {
		t.Fatalf("ReadExecStream: %v", err)
	}
	return code, out.String(), errOut.String()
}

func findHostCgroupByCmdline(t *testing.T, marker string) string {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatalf("read /proc: %v", err)
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || !bytes.Contains(raw, []byte(marker)) {
			continue
		}
		cg, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cgroup"))
		if err == nil {
			return strings.TrimSpace(string(cg))
		}
	}
	return ""
}
