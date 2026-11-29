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
)

// TestReverseTunnelRecipeRejectsCommandAndUnixSocket exercises the hardened
// reverse-tunnel sshd_config Match block and authorized_keys line documented in
// docs/how-to/reach-a-host-behind-nat.md (isolation spec 14.13, plan H16):
//   - Running a command with the tunnel key fails (command="/bin/false").
//   - Opening a remote Unix socket (-R /path) fails (AllowStreamLocalForwarding no).
//   - Listening on a port outside permitlisten fails.
//   - Holding the permitted TCP reverse tunnel (-N -R 127.0.0.1:<port>:...) works.
func TestReverseTunnelRecipeRejectsCommandAndUnixSocket(t *testing.T) {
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

	// Use a short directory under /tmp so Unix socket paths fit sun_path.
	dir, err := os.MkdirTemp("", "rtun-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	hostKey := filepath.Join(dir, "host_ed25519")
	clientKey := filepath.Join(dir, "client_ed25519")
	for _, k := range []string{hostKey, clientKey} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k)
		out, kerr := cmd.CombinedOutput()
		cancel()
		if kerr != nil {
			t.Fatalf("ssh-keygen %s: %v\n%s", k, kerr, out)
		}
	}
	pubKeyBytes, err := os.ReadFile(clientKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	sshdPort := freeLoopbackPort(t)
	allowedPort := freeLoopbackPort(t)
	disallowedPort := freeLoopbackPort(t)

	// Start a local echo server representing the NAT-ed host's local sshd.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	targetPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := echoLn.Accept()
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

	// Exact authorized_keys restriction from isolation spec 14.13 and
	// docs/how-to/reach-a-host-behind-nat.md.
	authKeys := filepath.Join(dir, "authorized_keys")
	authLine := fmt.Sprintf(
		"restrict,port-forwarding,permitlisten=\"localhost:%d\",command=\"/bin/false\" %s\n",
		allowedPort, strings.TrimSpace(string(pubKeyBytes)),
	)
	if err := os.WriteFile(authKeys, []byte(authLine), 0o600); err != nil {
		t.Fatal(err)
	}

	// Exact sshd_config Match block from docs/how-to/reach-a-host-behind-nat.md.
	sshdCfg := filepath.Join(dir, "sshd_config")
	cfgBody := fmt.Sprintf(`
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

Match User %s
  AllowTcpForwarding remote
  AllowStreamLocalForwarding no
  X11Forwarding no
  AllowAgentForwarding no
  PermitTTY no
`, sshdPort, hostKey, filepath.Join(dir, "sshd.pid"), authKeys, cu.Username)
	if err := os.WriteFile(sshdCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify sshd accepts the config before starting the daemon.
	tctx, tcancel := context.WithTimeout(context.Background(), 10*time.Second)
	chk := exec.CommandContext(tctx, sshdBin, "-t", "-f", sshdCfg)
	if out, cerr := chk.CombinedOutput(); cerr != nil {
		tcancel()
		t.Skipf("unprivileged sshd -t unsupported in this environment: %v\n%s", cerr, out)
	}
	tcancel()

	sshdCtx, sshdCancel := context.WithCancel(context.Background())
	sshdCmd := exec.CommandContext(sshdCtx, sshdBin, "-D", "-e", "-f", sshdCfg)
	var sshdLog bytes.Buffer
	sshdCmd.Stderr = &sshdLog
	if err := sshdCmd.Start(); err != nil {
		sshdCancel()
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		sshdCancel()
		_ = sshdCmd.Wait()
	})

	waitTCPReady(t, fmt.Sprintf("127.0.0.1:%d", sshdPort), 5*time.Second, &sshdLog)

	knownHosts := filepath.Join(dir, "known_hosts")
	hostPub, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	khLine := fmt.Sprintf("[127.0.0.1]:%d %s\n", sshdPort, strings.TrimSpace(string(hostPub)))
	if err := os.WriteFile(knownHosts, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	baseArgs := []string{
		"-F", "/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "ConnectTimeout=5",
		"-i", clientKey,
		"-l", cu.Username,
		"-p", fmt.Sprintf("%d", sshdPort),
	}

	// 1. Trying to run a command must fail (command="/bin/false").
	cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
	cmdRun := exec.CommandContext(cctx, "ssh", append(append([]string{}, baseArgs...), "127.0.0.1", "echo pwned")...)
	var cmdOut, cmdErr bytes.Buffer
	cmdRun.Stdout = &cmdOut
	cmdRun.Stderr = &cmdErr
	runErr := cmdRun.Run()
	ccancel()
	if runErr == nil {
		t.Fatalf("command over reverse-tunnel key unexpectedly succeeded; stdout=%q stderr=%q", cmdOut.String(), cmdErr.String())
	}
	if strings.Contains(cmdOut.String(), "pwned") {
		t.Fatalf("command ran despite command=/bin/false: stdout=%q", cmdOut.String())
	}

	// 2. Trying to open a remote Unix socket (-R /path) must fail.
	sockPath := filepath.Join(dir, "evil.sock")
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	sockArgs := append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("%s:127.0.0.1:%d", sockPath, targetPort),
		"127.0.0.1",
	)
	sockOut, sockErr := exec.CommandContext(sctx, "ssh", sockArgs...).CombinedOutput()
	scancel()
	if sockErr == nil {
		t.Fatalf("-R %s unexpectedly succeeded:\n%s", sockPath, sockOut)
	}
	if _, statErr := os.Stat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("remote Unix socket %s was created despite AllowStreamLocalForwarding no", sockPath)
	}

	// 3. Forwarding a TCP port outside permitlisten must fail.
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	badPortArgs := append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("localhost:%d:127.0.0.1:%d", disallowedPort, targetPort),
		"127.0.0.1",
	)
	badPortOut, badPortErr := exec.CommandContext(pctx, "ssh", badPortArgs...).CombinedOutput()
	pcancel()
	if badPortErr == nil {
		t.Fatalf("-R on disallowed port %d unexpectedly succeeded:\n%s", disallowedPort, badPortOut)
	}

	// 4. Holding the permitted reverse TCP tunnel with ssh -N must succeed.
	// OpenSSH matches permitlisten="localhost:<port>" against "-R localhost:<port>:..."
	// (or "-R <port>:..."), not a literal "127.0.0.1" bind address.
	tunCtx, tunCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer tunCancel()
	tunArgs := append(append([]string{}, baseArgs...),
		"-N", "-o", "ExitOnForwardFailure=yes",
		"-R", fmt.Sprintf("localhost:%d:127.0.0.1:%d", allowedPort, targetPort),
		"127.0.0.1",
	)
	tunCmd := exec.CommandContext(tunCtx, "ssh", tunArgs...)
	var tunLog bytes.Buffer
	tunCmd.Stderr = &tunLog
	if err := tunCmd.Start(); err != nil {
		t.Fatalf("start reverse tunnel: %v", err)
	}
	defer func() {
		tunCancel()
		_ = tunCmd.Wait()
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", allowedPort)
	waitTCPReady(t, addr, 5*time.Second, &tunLog)

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded port %s: %v\ntunnel stderr: %s", addr, err, tunLog.String())
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const want = "hello-through-reverse-tunnel\n"
	if _, err := io.WriteString(conn, want); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echoed bytes through tunnel: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("echoed %q, want %q", string(buf), want)
	}
}

func findSSHDBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	return ""
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitTCPReady(t *testing.T, addr string, timeout time.Duration, stderr *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; stderr:\n%s", addr, stderr.String())
}
