package supervisor_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
	"github.com/iamlakshya/simstim/internal/client/sshserve"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestSupervisorIdleStopHeldBySSHOpen(t *testing.T) {
	th := hosttest.New(t)
	h, tr := th.ClientHost("box")

	const id = "wssh2345"
	seedWalledManifest(t, id, "shell")

	sb := newFakeSandbox(t)
	supDone := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     30 * time.Millisecond,
		StopGrace:        100 * time.Millisecond,
		IdleStop:         150 * time.Millisecond,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_, ctlW := startFakeGuestLink(t, sb)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	presence, err := client.OpenSSHPresence(ctx, tr, h, id)
	if err != nil {
		t.Fatalf("OpenSSHPresence: %v", err)
	}
	// Transition guest to idle; while ssh.open is held, idle_stop must not fire.
	if err := ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: id, State: host.StateIdle, Source: "hook"}); err != nil {
		t.Fatalf("send idle event: %v", err)
	}
	select {
	case err := <-supDone:
		t.Fatalf("supervisor stopped early while ssh.open was held: %v", err)
	case <-time.After(350 * time.Millisecond):
	}

	// Closing the SSH presence lets idle_stop fire cleanly.
	_ = presence.Close()
	select {
	case err := <-supDone:
		if err != nil {
			t.Fatalf("RunWith returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not idle-stop after ssh.open closed")
	}
	lm, err := host.LoadManifest(id)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	if lm.Status.State != host.StateStopped || lm.SSHConnections != 0 {
		t.Fatalf("after idle_stop: state=%q ssh_connections=%d, want stopped/0", lm.Status.State, lm.SSHConnections)
	}
}

func TestSupervisorChildSSHPresenceConcurrentAndKill(t *testing.T) {
	th := hosttest.New(t)
	h, tr := th.ClientHost("box")

	work := filepath.Join(th.Home, "childwork")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	const primaryID = "wpri2345"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        primaryID,
		Name:      "primary",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:       work,
		Env:       []string{"HOME=" + th.Home, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(primaryID), BootID: host.BootID()},
		Status:    host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			WorkspaceHost:  work,
			WorkspaceGuest: work,
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := &inProcSandbox{runDir: paths.GuestRuntimeDir(primaryID)}
	supDone := make(chan error, 1)
	go func() {
		supDone <- runTestSupervisor(primaryID, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        time.Second,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(primaryID, "kill", nil, 3*time.Second)
		select {
		case <-supDone:
		case <-time.After(5 * time.Second):
		}
		_ = os.RemoveAll(paths.SessionDir(primaryID))
	})

	hosttest.WaitFor(t, 10*time.Second, "primary supervisor running", func() bool {
		lm, err := host.LoadManifest(primaryID)
		return err == nil && lm.Status.State == host.StateWorking
	})

	childInfo, err := host.SpawnInSandbox(api.NewArgs{
		In:    primaryID,
		Agent: "shell",
		Argv:  []string{"/bin/sh", "-c", "sleep 60"},
		Name:  "child-sh",
	})
	if err != nil {
		t.Fatalf("SpawnInSandbox: %v", err)
	}
	childID := childInfo.ID
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(childID)) })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	diagState := func() string {
		var parts []string
		if pm, perr := host.LoadManifest(primaryID); perr == nil {
			parts = append(parts, fmt.Sprintf("primary=%s(%q)", pm.Status.State, pm.Status.Reason))
		}
		if cm, cerr := host.LoadManifest(childID); cerr == nil {
			parts = append(parts, fmt.Sprintf("child=%s(%q,ssh=%d)", cm.Status.State, cm.Status.Reason, cm.SSHConnections))
		}
		return strings.Join(parts, " ")
	}

	// Hammer concurrent ssh.open / ssh.close streams against the child session
	// to verify child manifest saves stay strictly serialized under saveMu and
	// converge to SSHConnections == 0 without stale writes.
	var wg sync.WaitGroup
	const workers = 10
	errCh := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, perr := client.OpenSSHPresence(ctx, tr, h, childID)
			if perr != nil {
				errCh <- perr
				return
			}
			time.Sleep(15 * time.Millisecond)
			_ = p.Close()
		}()
	}
	wg.Wait()
	close(errCh)
	for perr := range errCh {
		t.Fatalf("OpenSSHPresence(child): %v (%s)", perr, diagState())
	}
	hosttest.WaitFor(t, 5*time.Second, "child SSHConnections returns to 0", func() bool {
		lm, lerr := host.LoadManifest(childID)
		return lerr == nil && lm.SSHConnections == 0
	})

	// Race ssh.open close against killing the child session: final saved child
	// manifest must stay StateExited with SSHConnections == 0.
	p, err := client.OpenSSHPresence(ctx, tr, h, childID)
	if err != nil {
		t.Fatalf("OpenSSHPresence before kill: %v (%s)", err, diagState())
	}
	doneKill := make(chan struct{})
	go func() {
		defer close(doneKill)
		_, _ = host.HolderRequest(childID, "kill", nil, 5*time.Second)
	}()
	_ = p.Close()
	<-doneKill

	hosttest.WaitFor(t, 5*time.Second, "killed child manifest stays exited with 0 ssh", func() bool {
		lm, lerr := host.LoadManifest(childID)
		return lerr == nil && lm.Status.State == host.StateExited && lm.SSHConnections == 0
	})
}

func TestWalledDirectTCPIPPolicyAllowPort(t *testing.T) {
	th := hosttest.New(t)
	h, tr := th.ClientHost("box")

	const id = "pprt2345"
	workDir := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "shell",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:       workDir,
		Env:       []string{"HOME=" + th.Home, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color"},
		Term:      host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:       host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Wall: &host.WallRecord{
			Level:          "process",
			Driver:         "plain",
			Preset:         "open",
			WorkspaceHost:  workDir,
			WorkspaceGuest: workDir,
			At:             now,
		},
		Layers: []api.Layer{{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "open"}}},
		Status: host.Status{State: host.StateStarting, Since: now},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := &inProcSandbox{runDir: paths.GuestRuntimeDir(id)}
	supDone := make(chan error, 1)
	go func() {
		supDone <- runTestSupervisor(id, sb, supervisor.Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     200 * time.Millisecond,
			StopGrace:        time.Second,
		})
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(hosttest.DefaultWaitTimeout):
		}
		_ = os.RemoveAll(paths.SessionDir(id))
	})
	waitSupervisorRunning(t, id, supDone)

	// Start a loopback TCP echo server reachable via guest port streams.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	echoPortStr := strconv.Itoa(echoPort)

	// Start sshserve over a loopback TCP connection backed by SessionSSHBackend
	// (net.Pipe is unbuffered so simultaneous SSH version writes would deadlock).
	hostKey, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	backend := &client.SessionSSHBackend{Host: h, SessionID: id, Transport: tr, Walled: true}
	srvDone := make(chan error, 1)
	go func() {
		srvConn, aerr := sshLn.Accept()
		if aerr != nil {
			srvDone <- aerr
			return
		}
		defer srvConn.Close()
		srvDone <- sshserve.Serve(ctx, srvConn, hostKey, backend)
	}()
	cliConn, err := net.Dial("tcp", sshLn.Addr().String())
	if err != nil {
		_ = sshLn.Close()
		t.Fatalf("ssh dial: %v", err)
	}
	t.Cleanup(func() {
		_ = cliConn.Close()
		_ = sshLn.Close()
		<-srvDone
	})

	cc, chans, reqs, err := ssh.NewClientConn(cliConn, "shell.box."+brand.Name, &ssh.ClientConfig{
		User:            "agent",
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	})
	if err != nil {
		t.Fatalf("ssh client handshake: %v", err)
	}
	sshCli := ssh.NewClient(cc, chans, reqs)
	defer sshCli.Close()

	openDirect := func() (ssh.Channel, error) {
		ch, cReqs, oerr := sshCli.OpenChannel("direct-tcpip", ssh.Marshal(struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}{"127.0.0.1", uint32(echoPort), "127.0.0.1", 55555}))
		if oerr != nil {
			return nil, oerr
		}
		go ssh.DiscardRequests(cReqs)
		return ch, nil
	}

	// 1. Before any grant, direct-tcpip is refused with ssh.Prohibited naming policy allow port.
	if ch, oerr := openDirect(); oerr == nil {
		_ = ch.Close()
		t.Fatal("direct-tcpip without grant succeeded, want refusal")
	} else {
		var oce *ssh.OpenChannelError
		if !errors.As(oerr, &oce) || oce.Reason != ssh.Prohibited || !strings.Contains(oce.Message, brand.Name+" policy allow port") {
			t.Fatalf("ungranted direct-tcpip err = %#v, want ssh.Prohibited naming policy allow port", oerr)
		}
	}

	// 2. Grant via policy.add (the exact RPC sent by `policy allow port N --in host/id`).
	rawAdd, err := host.HolderRequest(id, api.OpPolicyAdd, api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorPort),
		Target: echoPortStr,
		Source: "cli",
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("policy.add allow port: %v", err)
	}
	var addRes api.PolicyRuleResult
	if err := json.Unmarshal(rawAdd, &addRes); err != nil {
		t.Fatalf("unmarshal policy.add result: %v", err)
	}
	if addRes.When != "now" || addRes.Rule.ID == "" {
		t.Fatalf("policy.add result = %+v, want When=now and non-empty rule ID", addRes)
	}

	// Manifest GrantedPorts and `ports` reflect the policy grant immediately.
	lm, err := host.LoadManifest(id)
	if err != nil || !slices.Contains(lm.GrantedPorts, echoPort) {
		t.Fatalf("manifest GrantedPorts = %v (%v), want %d", lm.GrantedPorts, err, echoPort)
	}
	rawPorts, err := host.HolderRequest(id, "ports", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("ports: %v", err)
	}
	var ports []api.Port
	if err := json.Unmarshal(rawPorts, &ports); err != nil {
		t.Fatalf("unmarshal ports: %v", err)
	}
	var sawGranted bool
	for _, p := range ports {
		if p.Port == echoPort && p.Granted {
			sawGranted = true
		}
	}
	if !sawGranted {
		t.Fatalf("ports = %+v, want port %d Granted=true", ports, echoPort)
	}

	// 3. direct-tcpip now succeeds and echoes bytes end-to-end.
	ch, err := openDirect()
	if err != nil {
		t.Fatalf("direct-tcpip after policy allow port: %v", err)
	}
	if _, err := ch.Write([]byte("hello-policy-port")); err != nil {
		t.Fatalf("write direct-tcpip: %v", err)
	}
	_ = ch.CloseWrite()
	gotEcho, err := io.ReadAll(ch)
	_ = ch.Close()
	if err != nil || string(gotEcho) != "hello-policy-port" {
		t.Fatalf("direct-tcpip echo = %q (%v), want hello-policy-port", gotEcho, err)
	}

	// 4. port.grant sees AlreadyGranted=true, and port.revoke keeps the policy grant alive.
	rawGrant, err := host.HolderRequest(id, api.OpPortGrant, map[string]int{"port": echoPort}, 5*time.Second)
	if err != nil {
		t.Fatalf("port.grant while policy allowed: %v", err)
	}
	var grantRes api.PortGrantResult
	if err := json.Unmarshal(rawGrant, &grantRes); err != nil || !grantRes.AlreadyGranted {
		t.Fatalf("port.grant result = %+v (%v), want AlreadyGranted=true", grantRes, err)
	}
	if _, err := host.HolderRequest(id, api.OpPortRevoke, map[string]int{"port": echoPort}, 5*time.Second); err != nil {
		t.Fatalf("port.revoke while policy allowed: %v", err)
	}

	// 5. Lockdown pauses the session policy port grant; lifting lockdown restores it.
	lockOn := true
	if _, err := host.HolderRequest(id, api.OpPolicyReplace, api.PolicyReplaceArgs{ID: id, Lockdown: &lockOn}, 5*time.Second); err != nil {
		t.Fatalf("policy.replace lockdown=true: %v", err)
	}
	if chLock, oerr := openDirect(); oerr == nil {
		_ = chLock.Close()
		t.Fatal("direct-tcpip succeeded during lockdown, want refusal")
	}
	lockOff := false
	if _, err := host.HolderRequest(id, api.OpPolicyReplace, api.PolicyReplaceArgs{ID: id, Lockdown: &lockOff}, 5*time.Second); err != nil {
		t.Fatalf("policy.replace lockdown=false: %v", err)
	}

	// 6. Active direct-tcpip stream closes promptly when policy.rm removes the port rule.
	ch2, err := openDirect()
	if err != nil {
		t.Fatalf("direct-tcpip after lockdown off: %v", err)
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rerr := ch2.Read(buf)
		readDone <- rerr
	}()
	if _, err := host.HolderRequest(id, api.OpPolicyRm, api.PolicyRemoveArgs{ID: id, Target: addRes.Rule.ID}, 5*time.Second); err != nil {
		t.Fatalf("policy.rm port rule: %v", err)
	}
	select {
	case <-readDone:
	case <-time.After(4 * time.Second):
		t.Fatal("active direct-tcpip stream did not close after policy.rm")
	}
	_ = ch2.Close()
	if chAfter, oerr := openDirect(); oerr == nil {
		_ = chAfter.Close()
		t.Fatal("direct-tcpip succeeded after policy.rm, want refusal")
	}

	// 7. policy deny port revokes an active port.grant and refuses new port.grant with policy_denied.
	if _, err := host.HolderRequest(id, api.OpPortGrant, map[string]int{"port": echoPort}, 5*time.Second); err != nil {
		t.Fatalf("port.grant before deny: %v", err)
	}
	if _, err := host.HolderRequest(id, api.OpPolicyAdd, api.PolicyAddArgs{
		ID:     id,
		Action: "deny",
		Door:   string(api.DoorPort),
		Target: echoPortStr,
		Source: "cli",
	}, 5*time.Second); err != nil {
		t.Fatalf("policy.add deny port: %v", err)
	}
	if chDenied, oerr := openDirect(); oerr == nil {
		_ = chDenied.Close()
		t.Fatal("direct-tcpip succeeded after policy deny port, want refusal")
	}
	if _, err := host.HolderRequest(id, api.OpPortGrant, map[string]int{"port": echoPort}, 5*time.Second); err == nil {
		t.Fatal("port.grant succeeded after policy deny port, want refusal")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_denied" {
			t.Fatalf("port.grant after deny = %#v, want policy_denied", err)
		}
	}
}
