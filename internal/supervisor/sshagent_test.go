package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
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
	"golang.org/x/crypto/ssh/agent"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func genEd25519KeyPair(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey, []byte) {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "deploy")
	if err != nil {
		t.Fatalf("marshal ed25519: %v", err)
	}
	return priv, pub, pem.EncodeToMemory(blk)
}

func genRSAKeyPair(t *testing.T) (ssh.PublicKey, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh rsa public key: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "rsa-deploy")
	if err != nil {
		t.Fatalf("marshal rsa: %v", err)
	}
	return pub, pem.EncodeToMemory(blk)
}

func readAuditEntries(t *testing.T, path string) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []AuditEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestSSHAgentConcurrentSignArmAndClose(t *testing.T) {
	_, edPub1, edPEM1 := genEd25519KeyPair(t)
	_, edPub2, edPEM2 := genEd25519KeyPair(t)
	rsaPub1, rsaPEM1 := genRSAKeyPair(t)
	rsaPub2, rsaPEM2 := genRSAKeyPair(t)

	store := newSSHAgentStore()
	if _, err := store.Arm("DEPLOY_ED", edPEM1); err != nil {
		t.Fatalf("Arm(DEPLOY_ED): %v", err)
	}
	if _, err := store.Arm("DEPLOY_RSA", rsaPEM1); err != nil {
		t.Fatalf("Arm(DEPLOY_RSA): %v", err)
	}

	payload := []byte("concurrent-sign-payload")
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent signers using both ed25519 and RSA keys across Arm replacement and Close.
	for _, pair := range []struct {
		pub   ssh.PublicKey
		flags agent.SignatureFlags
	}{
		{edPub1, 0},
		{edPub2, 0},
		{rsaPub1, agent.SignatureFlagRsaSha256},
		{rsaPub2, agent.SignatureFlagRsaSha512},
	} {
		wg.Add(1)
		go func(pub ssh.PublicKey, flags agent.SignatureFlags) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _, sig, err := store.sign(pub, payload, flags)
				if err != nil {
					continue
				}
				if verr := pub.Verify(payload, sig); verr != nil {
					t.Errorf("signature failed verify during concurrent Arm/Close: %v", verr)
					return
				}
			}
		}(pair.pub, pair.flags)
	}

	// Repeatedly replace keys in place under Arm (which zeroes the old private key).
	for i := range 25 {
		if i%2 == 0 {
			if _, err := store.Arm("DEPLOY_ED", edPEM2); err != nil {
				t.Fatalf("Arm replace ed2: %v", err)
			}
			if _, err := store.Arm("DEPLOY_RSA", rsaPEM2); err != nil {
				t.Fatalf("Arm replace rsa2: %v", err)
			}
		} else {
			if _, err := store.Arm("DEPLOY_ED", edPEM1); err != nil {
				t.Fatalf("Arm replace ed1: %v", err)
			}
			if _, err := store.Arm("DEPLOY_RSA", rsaPEM1); err != nil {
				t.Fatalf("Arm replace rsa1: %v", err)
			}
		}
	}

	// Close zeroes every key while signers are still active.
	store.Close()
	close(stop)
	wg.Wait()

	if got := store.list(); len(got) != 0 {
		t.Fatalf("list after Close = %d keys, want 0", len(got))
	}
}

func TestSSHAgentProtocolAndAudit(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	aud, err := openAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	_, edPub, edPEM := genEd25519KeyPair(t)
	rsaPub, rsaPEM := genRSAKeyPair(t)

	store := newSSHAgentStore()
	defer store.Close()

	edFP, err := store.Arm("DEPLOY_KEY", edPEM)
	if err != nil {
		t.Fatalf("Arm(DEPLOY_KEY): %v", err)
	}
	if edFP != ssh.FingerprintSHA256(edPub) {
		t.Fatalf("fingerprint = %q, want %q", edFP, ssh.FingerprintSHA256(edPub))
	}
	rsaFP, err := store.Arm("RSA_KEY", rsaPEM)
	if err != nil {
		t.Fatalf("Arm(RSA_KEY): %v", err)
	}
	if rsaFP != ssh.FingerprintSHA256(rsaPub) {
		t.Fatalf("rsa fingerprint = %q, want %q", rsaFP, ssh.FingerprintSHA256(rsaPub))
	}

	c1, c2 := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- agent.ServeAgent(&sessionSSHAgent{
			store:     store,
			audit:     aud,
			sessionID: "sess1234",
		}, c2)
		_ = c2.Close()
	}()

	cli := agent.NewClient(c1)

	// 1. List returns only the armed keys with their secret names as comments.
	listed, err := cli.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 2 || listed[0].Comment != "DEPLOY_KEY" || listed[1].Comment != "RSA_KEY" {
		t.Fatalf("listed = %+v, want [DEPLOY_KEY RSA_KEY]", listed)
	}

	// 2. Sign (ed25519) & SignWithFlags (RSA SHA-256 / SHA-512) produce valid signatures.
	payload := []byte("session-payload-1")
	sig, err := cli.Sign(edPub, payload)
	if err != nil {
		t.Fatalf("Sign(ed25519): %v", err)
	}
	if err := edPub.Verify(payload, sig); err != nil {
		t.Fatalf("ed25519 signature failed verify: %v", err)
	}
	rsaSig, err := cli.SignWithFlags(rsaPub, payload, agent.SignatureFlagRsaSha256)
	if err != nil {
		t.Fatalf("SignWithFlags(rsa-sha2-256): %v", err)
	}
	if rsaSig.Format != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("rsa sig format = %q, want %q", rsaSig.Format, ssh.KeyAlgoRSASHA256)
	}
	if err := rsaPub.Verify(payload, rsaSig); err != nil {
		t.Fatalf("rsa-sha2-256 signature failed verify: %v", err)
	}

	// 3. Every mutating operation and unknown extension is refused.
	extraPriv, _, _ := genEd25519KeyPair(t)
	if err := cli.Add(agent.AddedKey{PrivateKey: extraPriv, Comment: "evil"}); err == nil {
		t.Error("Add unexpectedly succeeded")
	}
	if err := cli.Remove(edPub); err == nil {
		t.Error("Remove unexpectedly succeeded")
	}
	if err := cli.RemoveAll(); err == nil {
		t.Error("RemoveAll unexpectedly succeeded")
	}
	if err := cli.Lock([]byte("pw")); err == nil {
		t.Error("Lock unexpectedly succeeded")
	}
	if err := cli.Unlock([]byte("pw")); err == nil {
		t.Error("Unlock unexpectedly succeeded")
	}
	if _, err := cli.Extension("unknown@openssh.com", []byte("x")); err == nil {
		t.Error("unknown extension unexpectedly succeeded")
	}

	// 4. Forged session-bind@openssh.com (bad signature) is refused.
	hostPriv, hostPub, _ := genEd25519KeyPair(t)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	sessID := []byte("0123456789abcdef0123456789abcdef")
	badSig, err := hostSigner.Sign(rand.Reader, []byte("wrong-session-id"))
	if err != nil {
		t.Fatal(err)
	}
	badBind := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      hostPub.Marshal(),
		SessionID:    sessID,
		Signature:    ssh.Marshal(badSig),
		IsForwarding: false,
	})
	if _, err := cli.Extension(sessionBindExtension, badBind); err == nil {
		t.Error("forged session-bind@openssh.com unexpectedly succeeded")
	}

	// 5. Valid session-bind@openssh.com succeeds and attaches host_key to subsequent audit lines.
	goodSig, err := hostSigner.Sign(rand.Reader, sessID)
	if err != nil {
		t.Fatal(err)
	}
	goodBind := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      hostPub.Marshal(),
		SessionID:    sessID,
		Signature:    ssh.Marshal(goodSig),
		IsForwarding: false,
	})
	if _, err := cli.Extension(sessionBindExtension, goodBind); err != nil {
		t.Fatalf("valid session-bind@openssh.com failed: %v", err)
	}
	if _, err := cli.Sign(edPub, []byte("after-bind")); err != nil {
		t.Fatalf("Sign after session-bind failed: %v", err)
	}

	_ = c1.Close()
	<-srvDone

	// 6. Verify audit log recorded ssh_sign with fingerprint and bound host_key.
	entries := readAuditEntries(t, auditPath)
	var signDetails []sshSignAudit
	for _, e := range entries {
		if e.Event != "ssh_sign" {
			continue
		}
		var d sshSignAudit
		if err := json.Unmarshal([]byte(e.Detail), &d); err != nil {
			t.Fatalf("unmarshal ssh_sign detail %q: %v", e.Detail, err)
		}
		signDetails = append(signDetails, d)
	}
	if len(signDetails) != 3 {
		t.Fatalf("got %d ssh_sign audit entries, want 3: %+v", len(signDetails), signDetails)
	}
	if signDetails[0].Key != "DEPLOY_KEY" || signDetails[0].Fingerprint != edFP || signDetails[0].HostKey != "" {
		t.Errorf("signDetails[0] = %+v, want DEPLOY_KEY %s without host_key", signDetails[0], edFP)
	}
	if signDetails[1].Key != "RSA_KEY" || signDetails[1].Fingerprint != rsaFP || signDetails[1].Algorithm != ssh.KeyAlgoRSASHA256 {
		t.Errorf("signDetails[1] = %+v, want RSA_KEY %s %s", signDetails[1], rsaFP, ssh.KeyAlgoRSASHA256)
	}
	wantHostFP := ssh.FingerprintSHA256(hostPub)
	if signDetails[2].Key != "DEPLOY_KEY" || signDetails[2].HostKey != wantHostFP || signDetails[2].HostKeyType != hostPub.Type() {
		t.Errorf("signDetails[2] = %+v, want bound host_key=%s type=%s", signDetails[2], wantHostFP, hostPub.Type())
	}

	// 7. Close zeroes in-memory private key bytes and clears the list.
	store.mu.RLock()
	rawEd, ok := store.keys[0].rawKey.(*ed25519.PrivateKey)
	store.mu.RUnlock()
	if !ok || rawEd == nil {
		t.Fatalf("expected *ed25519.PrivateKey in store, got %T", store.keys[0].rawKey)
	}
	keySlice := *rawEd
	store.Close()
	for i, b := range keySlice {
		if b != 0 {
			t.Fatalf("private key byte %d not zeroed after Close()", i)
		}
	}
	if got := store.list(); len(got) != 0 {
		t.Fatalf("store.list() after Close = %d, want 0", len(got))
	}
}

func TestSupervisorRefusesAgentStreamWithoutSSHKeys(t *testing.T) {
	c1, c2 := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)

	supSess := link.New(c1, link.Supervisor, link.Options{})
	guestSess := link.New(c2, link.Guest, link.Options{})
	defer func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	}()

	s := &Supervisor{
		id: "nokeys01",
		m:  &host.Manifest{ID: "nokeys01", Wall: &host.WallRecord{Driver: "process"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		st, err := supSess.Accept(ctx)
		if err != nil {
			return
		}
		s.serveAgentStream(ctx, st)
	}()

	st, err := guestSess.Open(ctx, link.KindAgent, struct{}{})
	if err != nil {
		t.Fatalf("guest Open(KindAgent): %v", err)
	}
	defer st.Close()
	cli := agent.NewClient(st)
	if _, err := cli.List(); err == nil {
		t.Fatal("agent List succeeded when session had no ssh_keys")
	}
}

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
	conn, err := net.DialTimeout("unix", paths.Socket(id), 5*time.Second)
	if err != nil {
		t.Fatalf("dial supervisor %s: %v", id, err)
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
		t.Fatalf("write hello: %v", err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("read hello: %v", err)
	}
	argsBytes, err := json.Marshal(api.ExecArgs{ID: id, Argv: argv, Cwd: cwd, TimeoutMS: 20000})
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
		Opener: link.BridgeOpener, AllowVersionMismatch: true,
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

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Record the OpenSSH version in test logs (spec 7.9).
	sshVerOut, _ := exec.CommandContext(ctx, "ssh", "-V").CombinedOutput()
	sshVer := strings.TrimSpace(string(sshVerOut))
	t.Logf("OpenSSH version: %s", sshVer)

	// Short path for Unix sockets (macOS 104-byte sun_path limit).
	tmp, err := os.MkdirTemp("/tmp", "sshk-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "run"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	helperBin := filepath.Join(tmp, "bin", brand.HostBinary)
	if err := os.MkdirAll(filepath.Dir(helperBin), 0o700); err != nil {
		t.Fatal(err)
	}
	ldflags := "-X github.com/iamlakshya/" + brand.Name + "/internal/version.Version=" + version.Version
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", helperBin, "../../cmd/host")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/host: %v\n%s", err, string(out))
	}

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
		supDone <- RunWith(id, sb, Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     100 * time.Millisecond,
			StopGrace:        2 * time.Second,
			SecretsWait:      15 * time.Second,
		})
	}()
	defer func() {
		_, _ = host.HolderRequest(id, "kill", nil, 2*time.Second)
		select {
		case <-supDone:
		case <-time.After(10 * time.Second):
		}
	}()

	// Wait until supervisor socket appears, then deliver DEPLOY_KEY over "secrets".
	armDeadline := time.Now().Add(15 * time.Second)
	armed := false
	for time.Now().Before(armDeadline) {
		_, err := host.HolderRequest(id, "secrets", host.SecretsPayload{
			Env: map[string]api.Secret{"DEPLOY_KEY": api.Secret(deployPEM)},
		}, 3*time.Second)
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

	// Wait until session leaves StateStarting.
	waitDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(waitDeadline) {
		if lm, lerr := host.LoadManifest(id); lerr == nil && lm.Status.State != host.StateStarting {
			break
		}
		select {
		case err := <-supDone:
			t.Fatalf("supervisor exited early: %v", err)
		default:
			time.Sleep(50 * time.Millisecond)
		}
	}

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
		sup2Done <- RunWith(noKeyID, sb2, Options{
			HeartbeatTimeout: 10 * time.Second,
			TickInterval:     100 * time.Millisecond,
			StopGrace:        2 * time.Second,
		})
	}()
	defer func() {
		_, _ = host.HolderRequest(noKeyID, "kill", nil, 2*time.Second)
		select {
		case <-sup2Done:
		case <-time.After(10 * time.Second):
		}
	}()
	dl2 := time.Now().Add(10 * time.Second)
	for time.Now().Before(dl2) {
		if lm, lerr := host.LoadManifest(noKeyID); lerr == nil && lm.Status.State != host.StateStarting {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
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
