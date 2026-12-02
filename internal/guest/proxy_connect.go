package guest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// writeGuestSSHProxyConfig writes a minimal ~/.ssh/config inside a network-
// isolated process/gvisor sandbox (where ProxyURL is set and direct TCP cannot
// leave the namespace) so `ssh` and `git push` tunnel through the guest's
// loopback HTTP CONNECT proxy and obey the session's [network] allow rules.
// An existing ~/.ssh/config is left untouched.
func writeGuestSSHProxyConfig(home, helperExe string, microVM bool) error {
	if microVM || home == "" || helperExe == "" {
		return nil
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", sshDir, err)
	}
	root, err := os.OpenRoot(sshDir)
	if err != nil {
		return fmt.Errorf("open %s: %w", sshDir, err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("config", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("create ssh config: %w", err)
	}
	body := fmt.Sprintf("Host *\n  ProxyCommand %s proxy-connect %%h %%p\n", api.QuoteSSHProxyCommandArg(helperExe))
	if _, err := io.WriteString(f, body); err != nil {
		_ = f.Close()
		_ = root.Remove("config")
		return fmt.Errorf("write ssh config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove("config")
		return fmt.Errorf("close ssh config: %w", err)
	}
	return nil
}

// RunProxyConnect implements `<helper> proxy-connect <host> <port>` for OpenSSH
// ProxyCommand inside a walled sandbox. It opens an HTTP CONNECT tunnel through
// HTTP_PROXY (default http://127.0.0.1:3128) and splices stdin/stdout with it.
func RunProxyConnect(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 2 {
		return errors.New("proxy-connect requires <host> <port>. Try: use as an SSH ProxyCommand")
	}
	host := strings.TrimSpace(args[0])
	portStr := strings.TrimSpace(args[1])
	port, err := strconv.Atoi(portStr)
	if host == "" || strings.ContainsAny(host, " \t\r\n") || err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("proxy-connect: invalid target %q:%q. Try: pass a valid host and port", host, portStr)
	}
	proxyAddr, err := resolveConnectProxyAddr()
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(context.Background(), "tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("proxy-connect: dial proxy %s: %w. Try: check HTTP_PROXY inside the sandbox", proxyAddr, err)
	}
	defer func() { _ = conn.Close() }()

	target := net.JoinHostPort(host, strconv.Itoa(port))
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, reqStr); err != nil {
		return fmt.Errorf("proxy-connect: write CONNECT: %w. Try: check that the sandbox egress proxy is running", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("proxy-connect: read proxy response: %w. Try: check that the sandbox egress proxy is running", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		msg := strings.TrimSpace(string(body))
		if msg != "" && stderr != nil {
			_, _ = fmt.Fprintln(stderr, msg)
		}
		return fmt.Errorf("proxy-connect: %s refused by egress proxy (%s). Try: add %s to [network] allow in your config", target, resp.Status, host)
	}
	_ = conn.SetDeadline(time.Time{})

	// Pump stdin -> proxy in the background and return once the remote server
	// closes its half (proxy -> stdout finishes). Waiting on stdin EOF after
	// remote EOF would deadlock OpenSSH ProxyCommand when the server closes
	// first, because ssh waits for ProxyCommand stdout EOF before closing stdin.
	go func() {
		copyOneWay(conn, stdin)
	}()
	_, _ = io.Copy(stdout, br)
	return nil
}

func resolveConnectProxyAddr() (string, error) {
	raw := strings.TrimSpace(os.Getenv("HTTP_PROXY"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("http_proxy"))
	}
	if raw == "" {
		return "127.0.0.1:3128", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("proxy-connect: invalid HTTP_PROXY %q. Try: set HTTP_PROXY=http://127.0.0.1:3128", raw)
	}
	return u.Host, nil
}
