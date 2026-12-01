//go:build linux

package guest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
)

// TestLiveHostAPackageManagersInBwrap is an opt-in live proof run on host-a
// (with <BRAND>_LIVE_HOST_TEST=1). It runs bwrap --unshare-user --unshare-pid
// --unshare-net with a guest loopback proxy bridged to egress (default balanced
// policy) and verifies package manager env vars, home files, overrides, and
// registry CONNECT routing for npm, pip, cargo, and go.
func TestLiveHostAPackageManagersInBwrap(t *testing.T) {
	if os.Getenv(brand.Env("LIVE_HOST_TEST")) != "1" {
		t.Skip("set " + brand.Env("LIVE_HOST_TEST") + "=1 to run the live bwrap package-manager proof")
	}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatalf("bwrap missing: %v", err)
	}
	pyPath, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 missing: %v", err)
	}

	registries := []string{"registry.npmjs.org", "pypi.org", "proxy.golang.org", "crates.io"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "live-reg"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     append(append([]string(nil), registries...), "evil.example"),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "reg-ok:"+r.Host)
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	up.StartTLS()
	defer up.Close()

	ap, err := egress.NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
	res := staticResolver{"evil.example": {fakePub}}
	for _, h := range registries {
		res[h] = []netip.Addr{fakePub}
	}
	sd := &egress.SafeDialer{
		Addrs:    ap,
		Resolver: res,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	supConn, egConn := net.Pipe()
	egDone := make(chan error, 1)
	go func() {
		egDone <- egress.RunOnConn(ctx, "live-host-a", egConn, &egress.ServerOptions{Addrs: ap, Dialer: sd})
	}()
	cli, err := egress.NewClient(ctx, supConn, egress.StartArgs{Session: "host-a/pkg1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cli.Close()
		<-egDone
	}()

	gp, err := ListenProxy(ctx, cli, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gp.Serve(ctx)
	defer func() { _ = gp.Close() }()

	// Bridge the proxy over a Unix domain socket mounted inside bwrap's isolated netns.
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "proxy.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unixLn.Close() }()
	go func() {
		for {
			uc, uerr := unixLn.Accept()
			if uerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				pc, perr := net.DialTimeout("tcp", gp.Addr().String(), 2*time.Second)
				if perr != nil {
					return
				}
				defer func() { _ = pc.Close() }()
				done := make(chan struct{})
				go func() { _, _ = io.Copy(pc, c); close(done) }()
				_, _ = io.Copy(c, pc)
				<-done
			}(uc)
		}
	}()

	home := t.TempDir()
	base := []string{"HOME=/home/agent", "USER=agent", "PATH=/usr/local/bin:/usr/bin:/bin"}
	for k, v := range ProxyEnv("http://127.0.0.1:3128", agents.Agent{}) {
		base = append(base, k+"="+v)
	}
	env, err := ApplyPackageSettings(home, base, nil, PackageSettingsConfig{
		Level:         api.PackageLevelStrict,
		MinReleaseAge: "7d",
		Now:           time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}

	script := `
import os, socket, sys

for k, want in [
    ("npm_config_min_release_age", "7"),
    ("npm_config_ignore_scripts", "true"),
    ("npm_config_https_proxy", "http://127.0.0.1:3128"),
    ("CARGO_HTTP_PROXY", "http://127.0.0.1:3128"),
    ("YARN_NPM_MINIMAL_AGE_GATE", "10080"),
    ("YARN_ENABLE_SCRIPTS", "false"),
    ("PIP_UPLOADED_PRIOR_TO", "2026-11-21T12:00:00Z"),
    ("PIP_ONLY_BINARY", ":all:"),
    ("UV_EXCLUDE_NEWER", "2026-11-21T12:00:00Z"),
    ("UV_NO_BUILD", "1"),
    ("GOTOOLCHAIN", "local"),
    ("GOPROXY", "https://proxy.golang.org"),
    ("GOSUMDB", "sum.golang.org"),
    ("GOVCS", "*:off"),
]:
    got = os.environ.get(k)
    assert got == want, f"{k}={got!r}, want {want!r}"
assert "GOFLAGS" not in os.environ, "GOFLAGS must be absent"

with open("/home/agent/.config/pnpm/config.yaml") as f:
    assert "minimumReleaseAge: 10080" in f.read()
with open("/home/agent/.bunfig.toml") as f:
    assert "minimumReleaseAge = 604800" in f.read()

def proxy_connect(host):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect("/run/proxy/proxy.sock")
    s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
    line = s.recv(256).decode("utf-8", "replace").splitlines()[0]
    s.close()
    return line

for reg in ("registry.npmjs.org", "pypi.org", "proxy.golang.org", "crates.io"):
    line = proxy_connect(reg)
    assert " 200 " in line, f"{reg}: got {line!r}"
evil = proxy_connect("evil.example")
assert " 403 " in evil, f"evil.example: got {evil!r}"
print("HOST_A_PKG_OK")
`
	args := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
		"--uid", "1000", "--gid", "1000", "--cap-drop", "ALL", "--die-with-parent",
		"--proc", "/proc", "--dev", "/dev",
		"--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
		"--tmpfs", "/tmp",
		"--bind", home, "/home/agent",
		"--bind", sockDir, "/run/proxy",
		"--clearenv",
	}
	for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
		if fi, serr := os.Lstat(dir); serr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				if tgt, rerr := os.Readlink(dir); rerr == nil {
					args = append(args, "--symlink", tgt, dir)
				}
			} else if fi.IsDir() {
				args = append(args, "--ro-bind", dir, dir)
			}
		}
	}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			args = append(args, "--setenv", k, v)
		}
	}
	args = append(args, "--", pyPath, "-c", script)

	out, err := exec.CommandContext(ctx, bwrapPath, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("live host-a bwrap proof failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "HOST_A_PKG_OK") {
		t.Fatalf("missing HOST_A_PKG_OK:\n%s", string(out))
	}
}
