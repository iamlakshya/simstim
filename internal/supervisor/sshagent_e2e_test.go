package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

// startTestSSHGitServer starts an in-process SSH server on 127.0.0.1:0 that
// accepts only authorizedPub and runs real `git-receive-pack` against bareRepo.
func startTestSSHGitServer(t *testing.T, authorizedPub ssh.PublicKey, bareRepo string) (addr string, hostPub ssh.PublicKey, closeFn func()) {
	t.Helper()
	hostPriv, hPub, _ := genEd25519KeyPair(t)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	wantBlob := authorizedPub.Marshal()

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), wantBlob) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh git server: %v", err)
	}

	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(nc net.Conn) {
				defer wg.Done()
				defer nc.Close()
				_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
				sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go handleGitSSHChannel(ctx, ch, chReqs, bareRepo)
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), hPub, func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	}
}

func handleGitSSHChannel(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, bareRepo string) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		if !strings.HasPrefix(payload.Command, "git-receive-pack ") {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		cmd := exec.CommandContext(ctx, "git-receive-pack", bareRepo)
		cmd.Stdin = ch
		cmd.Stdout = ch
		cmd.Stderr = ch.Stderr()
		exitCode := uint32(0)
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				exitCode = uint32(ee.ExitCode())
			} else {
				exitCode = 1
			}
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitCode}))
		return
	}
}

func execInSupervisor(t *testing.T, ctx context.Context, id, cwd string, argv []string) (stdout, stderr string, exitCode int) {
	t.Helper()
	conn, err := net.DialTimeout("unix", paths.Socket(id), 15*time.Second)
	if err != nil {
		t.Fatalf("dial supervisor %s: %v", id, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		t.Fatal(err)
	}
	w := proto.NewWriter(conn)
	r := bufio.NewReaderSize(conn, 64<<10)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge",
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read hello: %v", err)
	}
	argsBytes, err := json.Marshal(api.ExecArgs{ID: id, Argv: argv, Cwd: cwd, TimeoutMS: 45000})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "exec", Args: argsBytes}); err != nil {
		t.Fatalf("write exec req: %v", err)
	}
	rf, err := proto.Read(r)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("read exec resp: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("exec refused: %+v", resp.Error)
	}
	ls := link.New(&bufferedConn{Conn: conn, r: r}, link.Guest, link.Options{
		Opener: link.BridgeOpener(), AllowVersionMismatch: true,
	})
	defer ls.Close()
	st, err := ls.Accept(ctx)
	if err != nil {
		t.Fatalf("accept exec stream: %v", err)
	}
	defer st.Close()
	_ = st.CloseWrite()
	var outBuf, errBuf bytes.Buffer
	code, err := api.ReadExecStream(st, &outBuf, &errBuf)
	if err != nil {
		t.Fatalf("ReadExecStream: %v", err)
	}
	return outBuf.String(), errBuf.String(), code
}

func TestSupervisorSSHKeyEndToEndGitPush(t *testing.T) {
	for _, bin := range []string{"git", "ssh", "ssh-add"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}

	// Short path for Unix sockets (macOS 104-byte sun_path limit).
	tmp := testhome.TempDir(t, "sk")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	helperBin := filepath.Join(tmp, "bin", brand.HostBinary)
	if err := os.MkdirAll(filepath.Dir(helperBin), 0o700); err != nil {
		t.Fatal(err)
	}
	buildCtx, buildCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	buildCmd := exec.CommandContext(buildCtx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", helperBin, "../../cmd/host")
	buildOut, buildErr := buildCmd.CombinedOutput()
	buildCancel()
	if buildErr != nil {
		t.Fatalf("build cmd/host: %v\n%s", buildErr, string(buildOut))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Record the OpenSSH version in test logs (spec 7.9).
	sshVerOut, _ := exec.CommandContext(ctx, "ssh", "-V").CombinedOutput()
	sshVer := strings.TrimSpace(string(sshVerOut))
	t.Logf("OpenSSH version: %s", sshVer)

	// Prepare bare target repo and local SSH git server.
	bareRepo := filepath.Join(tmp, "remote.git")
	if out, err := exec.CommandContext(ctx, "git", "init", "--bare", bareRepo).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, string(out))
	}
	_, deployPub, deployPEM := genEd25519KeyPair(t)
	deployFP := ssh.FingerprintSHA256(deployPub)

	sshAddr, hostPub, closeSSH := startTestSSHGitServer(t, deployPub, bareRepo)
	defer closeSSH()
	hostFP := ssh.FingerprintSHA256(hostPub)
	sshHost, sshPort, err := net.SplitHostPort(sshAddr)
	if err != nil {
		t.Fatal(err)
	}

	knownHosts := filepath.Join(tmp, "known_hosts")
	khLine := fmt.Sprintf("[%s]:%s %s", sshHost, sshPort, string(ssh.MarshalAuthorizedKey(hostPub)))
	if err := os.WriteFile(knownHosts, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	// Prepare a working git repository with one commit to push.
	workRepo := filepath.Join(tmp, "work")
	for _, args := range [][]string{
		{"init", "-b", "main", workRepo},
		{"-C", workRepo, "config", "user.name", "Test Agent"},
		{"-C", workRepo, "config", "user.email", "agent@example.com"},
	} {
		if out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(workRepo, "hello.txt"), []byte("pushed via sandbox ssh agent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-C", workRepo, "add", "hello.txt"},
		{"-C", workRepo, "commit", "-m", "initial commit"},
	} {
		if out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	id := "sshk0001"
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema: 1, ID: id, Name: "ssh-app", CreatedAt: now,
		Agent:   host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:     workRepo,
		Env:     []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp},
		Secrets: []string{"DEPLOY_KEY"},
		Term:    host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:     host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:  host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:   "none",
			Driver:  "plain",
			Version: version.Version,
			At:      now,
			SSHKeys: []string{"DEPLOY_KEY"},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	sb := NewPlainSandbox(id, helperBin, filepath.Join(tmp, "guest-run"))
	supDone := make(chan error, 1)
	go func() {
		supDone <- runTestSupervisor(id, sb, Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     100 * time.Millisecond,
			StopGrace:        2 * time.Second,
			SecretsWait:      45 * time.Second,
		})
	}()
	defer func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		select {
		case <-supDone:
		case <-time.After(supervisorTestWait):
		}
	}()

	// Wait until supervisor socket appears, then deliver DEPLOY_KEY over "secrets".
	armDeadline := time.Now().Add(45 * time.Second)
	armed := false
	for time.Now().Before(armDeadline) {
		_, err := host.HolderRequest(id, "secrets", host.SecretsPayload{
			Env: map[string]api.Secret{"DEPLOY_KEY": api.Secret(deployPEM)},
		}, 10*time.Second)
		if err == nil {
			armed = true
			break
		}
		select {
		case err := <-supDone:
			t.Fatalf("supervisor exited early before secrets: %v", err)
		default:
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !armed {
		t.Fatal("timed out sending secrets to supervisor")
	}

	// Wait until supervisor finishes booting and answers "info".
	waitPlainSupervisorReady(t, id, supDone)

	// 1. Verify SSH_AUTH_SOCK is set and private key never enters guest env.
	envOut, _, code := execInSupervisor(t, ctx, id, workRepo, []string{"/bin/sh", "-c", "env"})
	if code != 0 {
		t.Fatalf("exec env exit %d", code)
	}
	wantSock := filepath.Join(tmp, "guest-run", "ssh-agent.sock")
	if !strings.Contains(envOut, "SSH_AUTH_SOCK="+wantSock) {
		t.Fatalf("guest env missing SSH_AUTH_SOCK=%s:\n%s", wantSock, envOut)
	}
	if strings.Contains(envOut, "DEPLOY_KEY=") || strings.Contains(envOut, "OPENSSH PRIVATE KEY") {
		t.Fatalf("private key leaked into guest env:\n%s", envOut)
	}

	// 2. ssh-add -L lists only DEPLOY_KEY.
	listOut, listErr, code := execInSupervisor(t, ctx, id, workRepo, []string{"ssh-add", "-L"})
	if code != 0 {
		t.Fatalf("ssh-add -L exit=%d stderr=%q", code, listErr)
	}
	lines := strings.Split(strings.TrimSpace(listOut), "\n")
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " DEPLOY_KEY") {
		t.Fatalf("ssh-add -L = %q, want 1 key named DEPLOY_KEY", listOut)
	}

	// 3. Mutating agent ops (ssh-add -D) are refused.
	_, _, delCode := execInSupervisor(t, ctx, id, workRepo, []string{"ssh-add", "-D"})
	if delCode == 0 {
		t.Fatal("ssh-add -D unexpectedly succeeded")
	}

	// 4. Real git push over SSH using only the sandbox's SSH agent.
	gitSSH := fmt.Sprintf("ssh -p %s -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes -o IdentitiesOnly=no -o BatchMode=yes -o PasswordAuthentication=no -F /dev/null",
		sshPort, knownHosts)
	remoteURL := fmt.Sprintf("ssh://git@%s:%s/repo.git", sshHost, sshPort)
	pushCmd := fmt.Sprintf("GIT_SSH_COMMAND=%q git -C %q push %q main:refs/heads/main", gitSSH, workRepo, remoteURL)
	pushOut, pushErr, pushCode := execInSupervisor(t, ctx, id, workRepo, []string{"/bin/sh", "-c", pushCmd})
	if pushCode != 0 {
		t.Fatalf("git push failed (exit %d):\nstdout: %s\nstderr: %s", pushCode, pushOut, pushErr)
	}

	// 5. Verify pushed commit actually landed in bareRepo.
	headOut, err := exec.CommandContext(ctx, "git", "-C", bareRepo, "rev-parse", "refs/heads/main").CombinedOutput()
	if err != nil {
		t.Fatalf("bare repo missing refs/heads/main after push: %v\n%s", err, string(headOut))
	}
	wantHead, err := exec.CommandContext(ctx, "git", "-C", workRepo, "rev-parse", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(headOut)) != strings.TrimSpace(string(wantHead)) {
		t.Fatalf("bare HEAD = %q, want %q", strings.TrimSpace(string(headOut)), strings.TrimSpace(string(wantHead)))
	}

	// 6. Inspect audit log: must contain ssh_key_armed + ssh_sign (with key fp),
	//    must NEVER contain private key bytes, and record whether OpenSSH sent
	//    session-bind@openssh.com with host_key.
	auditBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(auditBytes), "PRIVATE KEY") {
		t.Fatal("private key material leaked into audit log")
	}
	entries := readAuditEntries(t, paths.AuditLog(id))
	var sawArmed, sawSign, sawHostKey bool
	for _, e := range entries {
		if e.Event == "ssh_key_armed" && strings.Contains(e.Detail, deployFP) {
			sawArmed = true
		}
		if e.Event == "ssh_sign" {
			var d sshSignAudit
			if err := json.Unmarshal([]byte(e.Detail), &d); err != nil {
				t.Fatalf("unmarshal ssh_sign: %v", err)
			}
			if d.Key == "DEPLOY_KEY" && d.Fingerprint == deployFP {
				sawSign = true
				if d.HostKey != "" {
					sawHostKey = true
					if d.HostKey != hostFP {
						t.Errorf("ssh_sign host_key = %q, want %q", d.HostKey, hostFP)
					}
				}
			}
		}
	}
	if !sawArmed {
		t.Errorf("audit log missing ssh_key_armed for %s:\n%s", deployFP, string(auditBytes))
	}
	if !sawSign {
		t.Errorf("audit log missing ssh_sign for %s:\n%s", deployFP, string(auditBytes))
	}
	t.Logf("OpenSSH (%s) sent session-bind@openssh.com host_key=%v (expected host FP %s)", sshVer, sawHostKey, hostFP)

	// 7. Verify a sandbox without ssh_keys strips SSH_AUTH_SOCK and never creates ssh-agent.sock.
	noKeyID := "noky0002"
	noKeyRun := filepath.Join(tmp, "guest-run-nokey")
	m2 := &host.Manifest{
		Schema: 1, ID: noKeyID, Name: "no-ssh-key", CreatedAt: now,
		Agent:  host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    tmp,
		Env:    []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "SSH_AUTH_SOCK=/tmp/host-laptop-agent.sock"},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(noKeyID), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Wall:   &host.WallRecord{Level: "none", Driver: "plain", Version: version.Version, At: now},
	}
	if err := m2.Save(); err != nil {
		t.Fatal(err)
	}
	sb2 := NewPlainSandbox(noKeyID, helperBin, noKeyRun)
	sup2Done := make(chan error, 1)
	go func() {
		sup2Done <- runTestSupervisor(noKeyID, sb2, Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     100 * time.Millisecond,
			StopGrace:        2 * time.Second,
		})
	}()
	defer func() {
		_, _ = host.HolderRequest(noKeyID, "kill", nil, 5*time.Second)
		select {
		case <-sup2Done:
		case <-time.After(supervisorTestWait):
		}
	}()
	waitPlainSupervisorReady(t, noKeyID, sup2Done)
	envOut2, _, code2 := execInSupervisor(t, ctx, noKeyID, tmp, []string{"/bin/sh", "-c", "env"})
	if code2 != 0 {
		t.Fatalf("exec env (no keys) exit %d", code2)
	}
	if strings.Contains(envOut2, "SSH_AUTH_SOCK=") {
		t.Fatalf("sandbox without ssh_keys leaked SSH_AUTH_SOCK:\n%s", envOut2)
	}
	if _, err := os.Stat(filepath.Join(noKeyRun, "ssh-agent.sock")); !os.IsNotExist(err) {
		t.Fatalf("sandbox without ssh_keys created ssh-agent.sock: %v", err)
	}
}
