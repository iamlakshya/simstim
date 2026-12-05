//go:build unix

package client_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func genSSHKeyPair(t *testing.T, path string) (pubLine, fingerprint string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %s: %v\n%s", path, err, out)
	}
	raw, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		t.Fatalf("parse public key %s: %v", path+".pub", err)
	}
	return strings.TrimSpace(string(raw)), ssh.FingerprintSHA256(pub)
}

func startLocalSSHD(t *testing.T, sshdBin, dir, name, hostKey, authKeys, extra string) int {
	t.Helper()
	port := freeLoopbackPort(t)
	cfgPath := filepath.Join(dir, "sshd_"+name+".conf")
	cfg := fmt.Sprintf(`
Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
LogLevel ERROR
%s
`, port, hostKey, filepath.Join(dir, "sshd_"+name+".pid"), authKeys, extra)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, cerr := exec.CommandContext(tctx, sshdBin, "-t", "-f", cfgPath).CombinedOutput()
	tcancel()
	if cerr != nil {
		t.Skipf("unprivileged sshd -t unsupported here: %v\n%s", cerr, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, sshdBin, "-D", "-e", "-f", cfgPath)
	var logBuf bytes.Buffer
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start sshd %s: %v", name, err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	waitTCPReady(t, fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second, &logBuf)
	return port
}

// TestProxyJumpHostSSHConfigEndToEnd verifies that a host whose ssh_config uses
// ProxyJump pins the destination's host key, reports the jump route, and runs
// commands through the existing client.SSH path without generated multi-hop
// config (decision 0065).
func TestProxyJumpHostSSHConfigEndToEnd(t *testing.T) {
	sshdBin := findSSHDBinary()
	if sshdBin == "" {
		t.Skip("sshd not installed")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	cu, err := user.Current()
	if err != nil {
		t.Skipf("cannot resolve current user: %v", err)
	}

	dir := testhome.TempDir(t, "pjump")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	jumpHostKey := filepath.Join(dir, "jump_ed25519")
	targetHostKey := filepath.Join(dir, "target_ed25519")
	clientKey := filepath.Join(dir, "client_ed25519")
	jumpPub, _ := genSSHKeyPair(t, jumpHostKey)
	_, targetFP := genSSHKeyPair(t, targetHostKey)
	clientPub, _ := genSSHKeyPair(t, clientKey)

	authKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(clientPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	jumpPort := startLocalSSHD(t, sshdBin, dir, "jump", jumpHostKey, authKeys, "AllowTcpForwarding yes\n")
	targetPort := startLocalSSHD(t, sshdBin, dir, "target", targetHostKey, authKeys, "")

	jumpKH := filepath.Join(dir, "jump_known_hosts")
	if err := os.WriteFile(jumpKH, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", jumpPort, jumpPub)), 0o600); err != nil {
		t.Fatal(err)
	}

	sshCfg := filepath.Join(dir, "repo_ssh_config")
	cfgBody := fmt.Sprintf(`Host jump-hop
    HostName 127.0.0.1
    Port %d
    User %s
    IdentityFile %s
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    UserKnownHostsFile %s

Host joined-target
    HostName 127.0.0.1
    Port %d
    User %s
    IdentityFile %s
    IdentitiesOnly yes
    ProxyJump jump-hop
`, jumpPort, cu.Username, clientKey, jumpKH, targetPort, cu.Username, clientKey)
	if err := os.WriteFile(sshCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	h := client.Host{
		Name:      "joined-box",
		SSH:       "joined-target",
		SSHConfig: sshCfg,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	route, err := client.ResolveHostRoute(ctx, h)
	if err != nil {
		t.Fatalf("ResolveHostRoute: %v", err)
	}
	if got := route.String(); got != "jump via jump-hop" {
		t.Fatalf("route = %q, want %q", got, "jump via jump-hop")
	}

	pin, err := client.PinHostKey(ctx, h, client.PinOptions{HostKey: targetFP})
	if err != nil {
		t.Fatalf("PinHostKey through ProxyJump: %v", err)
	}
	if pin.Fingerprint != targetFP {
		t.Fatalf("pinned %q, want %q", pin.Fingerprint, targetFP)
	}

	s := client.NewSSH(ctx, h, false)
	t.Cleanup(func() {
		ec, ecancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ecancel()
		s.ExitMaster(ec)
	})
	out, err := s.Run(ctx, "printf proxyjump-ok", nil)
	if err != nil {
		t.Fatalf("Run through ProxyJump: %v", err)
	}
	if string(out) != "proxyjump-ok" {
		t.Fatalf("Run output = %q, want proxyjump-ok", string(out))
	}
}

// TestAccountScriptSSHDDropInEnforcesRestrictions exercises the exact Match
// User drop-in emitted by client.BuildAccountScript and the authorized_keys
// restriction restrict,pty,port-forwarding against a real local sshd:
//   - Normal remote commands succeed.
//   - Local forwards to a Unix socket (as walled session forward uses) succeed.
//   - Remote TCP forwards (-R <port>) and remote Unix forwards (-R /path) fail.
func TestAccountScriptSSHDDropInEnforcesRestrictions(t *testing.T) {
	sshdBin := findSSHDBinary()
	if sshdBin == "" {
		t.Skip("sshd not installed")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	cu, err := user.Current()
	if err != nil {
		t.Skipf("cannot resolve current user: %v", err)
	}

	plan, err := client.BuildAccountScript("joined-box", cu.Username)
	if err != nil {
		t.Skipf("current username %q is not eligible for BuildAccountScript: %v", cu.Username, err)
	}

	dir := testhome.TempDir(t, "as")
	hostKey := filepath.Join(dir, "host_ed25519")
	clientKey := filepath.Join(dir, "client_ed25519")
	hostPub, _ := genSSHKeyPair(t, hostKey)
	clientPub, _ := genSSHKeyPair(t, clientKey)

	authKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte("restrict,pty,port-forwarding "+clientPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write the exact drop-in into sshd_config.d/ and verify sshd -T -C loads
	// all 10 directives through Include even when global PubkeyAuthentication is no.
	dropInDir := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dropInFile := filepath.Join(dropInDir, filepath.Base(plan.DropInPath))
	if err := os.WriteFile(dropInFile, []byte(plan.DropIn), 0o644); err != nil {
		t.Fatal(err)
	}
	checkCfg := filepath.Join(dir, "sshd_include_check.conf")
	checkBody := fmt.Sprintf("Include %s/*.conf\nHostKey %s\nPubkeyAuthentication no\n", dropInDir, hostKey)
	if err := os.WriteFile(checkCfg, []byte(checkBody), 0o600); err != nil {
		t.Fatal(err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 10*time.Second)
	effOut, err := exec.CommandContext(tctx, sshdBin, "-T", "-f", checkCfg, "-C", fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", cu.Username)).CombinedOutput()
	tcancel()
	if err != nil {
		t.Skipf("unprivileged sshd -T -C unsupported here: %v\n%s", err, effOut)
	}
	// sshd -T prints keywords in lower case on Linux but in their canonical
	// mixed case on macOS (OpenSSH 10.5p1): compare without case.
	effLines := "\n" + strings.ToLower(string(effOut)) + "\n"
	for _, want := range []string{
		"pubkeyauthentication yes",
		"authenticationmethods publickey",
		"authorizedkeysfile .ssh/authorized_keys",
		"allowtcpforwarding local",
		"allowstreamlocalforwarding local",
		"permitlisten none",
		"permittunnel no",
		"allowagentforwarding no",
		"x11forwarding no",
		"permituserrc no",
	} {
		if !strings.Contains(effLines, "\n"+want+"\n") {
			t.Fatalf("real sshd -T -C missing %q:\n%s", want, effOut)
		}
	}

	// In the live unprivileged sshd test we must point AuthorizedKeysFile at
	// the temp dir rather than the test runner's real ~/.ssh/authorized_keys,
	// while loading plan.DropIn verbatim through Include and setting global
	// PubkeyAuthentication no to prove the drop-in overrides it.
	liveExtra := fmt.Sprintf("\nMatch User %s\n    AuthorizedKeysFile %s\nMatch all\nInclude %s/*.conf\nPubkeyAuthentication no\n", cu.Username, authKeys, dropInDir)
	port := startLocalSSHD(t, sshdBin, dir, "restricted", hostKey, authKeys, liveExtra)

	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", port, hostPub)), 0o600); err != nil {
		t.Fatal(err)
	}

	baseArgs := []string{
		"-F", "/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "ConnectTimeout=5",
		"-i", clientKey,
		"-l", cu.Username,
		"-p", fmt.Sprintf("%d", port),
	}

	// 1. Running a remote command succeeds.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := exec.CommandContext(ctx, "ssh", append(append([]string{}, baseArgs...), "127.0.0.1", "printf restricted-ok")...).CombinedOutput()
	cancel()
	if err != nil || string(out) != "restricted-ok" {
		t.Fatalf("command failed: err=%v out=%q", err, out)
	}

	// 2. Local forward to a Unix socket succeeds (walled session forward path).
	unixSock := filepath.Join(dir, "svc.sock")
	uln, err := net.Listen("unix", unixSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uln.Close() })
	go func() {
		for {
			c, aerr := uln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	localPort := freeLoopbackPort(t)
	fwdCtx, fwdCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer fwdCancel()
	fwdCmd := exec.CommandContext(fwdCtx, "ssh", append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-L", fmt.Sprintf("127.0.0.1:%d:%s", localPort, unixSock),
		"127.0.0.1",
	)...)
	var fwdLog bytes.Buffer
	fwdCmd.Stderr = &fwdLog
	if err := fwdCmd.Start(); err != nil {
		t.Fatalf("start local unix forward: %v", err)
	}
	defer func() {
		fwdCancel()
		_ = fwdCmd.Wait()
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", localPort)
	waitTCPReady(t, addr, 10*time.Second, &fwdLog)
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local unix forward: %v\n%s", err, fwdLog.String())
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	const ping = "unix-fwd-ok\n"
	if _, err := io.WriteString(conn, ping); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(ping))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != ping {
		t.Fatalf("local unix forward echoed %q (err=%v), want %q", string(buf), err, ping)
	}

	// 3. Remote TCP forward (-R <port>) must fail.
	rPort := freeLoopbackPort(t)
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	rOut, rErr := exec.CommandContext(rctx, "ssh", append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("localhost:%d:127.0.0.1:%d", rPort, localPort),
		"127.0.0.1",
	)...).CombinedOutput()
	rcancel()
	if rErr == nil {
		t.Fatalf("-R TCP port unexpectedly succeeded:\n%s", rOut)
	}

	// 4. Remote Unix forward (-R /path) must fail.
	evilSock := filepath.Join(dir, "evil.sock")
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	sOut, sErr := exec.CommandContext(sctx, "ssh", append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("%s:127.0.0.1:%d", evilSock, localPort),
		"127.0.0.1",
	)...).CombinedOutput()
	scancel()
	if sErr == nil {
		t.Fatalf("-R Unix socket unexpectedly succeeded:\n%s", sOut)
	}
	if _, statErr := os.Stat(evilSock); !os.IsNotExist(statErr) {
		t.Fatalf("remote Unix socket %s was created", evilSock)
	}
}
