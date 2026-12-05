package guest

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/testhome"
)

type funcAgentOpener func(ctx context.Context) (*link.Stream, error)

func (f funcAgentOpener) OpenAgent(ctx context.Context) (*link.Stream, error) { return f(ctx) }

func TestSSHAgentBridgeRelaysBytesAndCleansUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Short path for Unix socket compatibility on Darwin.
	tmp := testhome.TempDir(t, "gs")

	c1, c2 := net.Pipe()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	supSess := link.New(c1, link.Supervisor, link.Options{})
	guestSess := link.New(c2, link.Guest, link.Options{})
	defer func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	}()

	// Supervisor side echoes back any bytes arriving on KindAgent.
	go func() {
		st, err := supSess.Accept(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		if st.Kind() != link.KindAgent {
			return
		}
		_, _ = io.Copy(st, st)
	}()

	sockPath := SSHAgentSocketPath(tmp)
	br, err := ListenSSHAgent(ctx, funcAgentOpener(func(ctx context.Context) (*link.Stream, error) {
		return guestSess.Open(ctx, link.KindAgent, struct{}{})
	}), sockPath, false)
	if err != nil {
		t.Fatalf("ListenSSHAgent: %v", err)
	}
	go br.Serve(ctx)

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket perm = %o, want 0600", perm)
	}

	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial agent socket: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	want := "ssh-agent-wire-bytes"
	if _, err := io.WriteString(conn, want); err != nil {
		t.Fatal(err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read echoed bytes: %v", err)
	}
	if string(got) != want {
		t.Fatalf("relayed = %q, want %q", string(got), want)
	}

	if err := br.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Errorf("socket still exists after Close: %v", err)
	}
}

func TestWriteGuestSSHProxyConfig(t *testing.T) {
	home := t.TempDir()
	helperPath := "/run/sandbox-helper/tools/init"
	if err := writeGuestSSHProxyConfig(home, helperPath, false); err != nil {
		t.Fatalf("writeGuestSSHProxyConfig: %v", err)
	}
	cfgPath := filepath.Join(home, ".ssh", "config")
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read ~/.ssh/config: %v", err)
	}
	if !strings.Contains(string(got), "ProxyCommand "+helperPath+" proxy-connect %h %p") {
		t.Fatalf("unexpected ssh config:\n%s", string(got))
	}

	// Path containing spaces and '%' is single-quoted with '%' doubled.
	pctHome := t.TempDir()
	if err := writeGuestSSHProxyConfig(pctHome, "/run/100% tools/init", false); err != nil {
		t.Fatalf("writeGuestSSHProxyConfig percent path: %v", err)
	}
	gotPct, err := os.ReadFile(filepath.Join(pctHome, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotPct), "ProxyCommand '/run/100%% tools/init' proxy-connect %h %p") {
		t.Fatalf("unexpected percent ssh config:\n%s", string(gotPct))
	}

	// Existing ~/.ssh/config must not be overwritten.
	custom := "Host *\n  User custom\n"
	if err := os.WriteFile(cfgPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestSSHProxyConfig(home, "/other/helper", false); err != nil {
		t.Fatalf("writeGuestSSHProxyConfig on existing file: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != custom {
		t.Fatalf("existing ~/.ssh/config overwritten: %q", string(after))
	}

	// Write errors must be surfaced rather than dropped.
	badHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(badHome, ".ssh"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestSSHProxyConfig(badHome, helperPath, false); err == nil {
		t.Fatal("expected error when ~/.ssh is a regular file")
	}
}

func TestRunProxyConnectAndServerCloseNoDeadlock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if req.Host == "denied.example:22" {
					_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				// Server writes banner and closes immediately without waiting for stdin EOF.
				_, _ = io.WriteString(conn, "SSH-2.0-TestServer\r\n")
			}(c)
		}
	}()

	t.Setenv("HTTP_PROXY", "http://"+ln.Addr().String())

	// 1. Server-initiated close must return immediately even when stdin stays open.
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	var stdout, stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- RunProxyConnect([]string{"github.com", "22"}, pr, &stdout, &stderr)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunProxyConnect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunProxyConnect hung waiting on stdin after server closed")
	}
	if stdout.String() != "SSH-2.0-TestServer\r\n" {
		t.Fatalf("stdout = %q, want SSH banner", stdout.String())
	}

	// 2. 403 refusal returns error and prints proxy reason on stderr.
	stderr.Reset()
	if err := RunProxyConnect([]string{"denied.example", "22"}, bytes.NewReader(nil), &stdout, &stderr); err == nil {
		t.Fatal("expected refusal error on 403")
	} else if !strings.Contains(err.Error(), "Try:") {
		t.Errorf("403 refusal error missing Try: hint: %v", err)
	}
	if !strings.Contains(stderr.String(), "denied") {
		t.Errorf("stderr = %q, want denied", stderr.String())
	}
}

func TestSSHAgentBridgeCloseClosesActiveConnectionsAndJoinsHandlers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tmp := testhome.TempDir(t, "gs")
	c1, c2 := net.Pipe()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	supSess := link.New(c1, link.Supervisor, link.Options{})
	guestSess := link.New(c2, link.Guest, link.Options{})
	defer func() {
		_ = supSess.Close()
		_ = guestSess.Close()
	}()

	supReadDone := make(chan struct{})
	go func() {
		st, err := supSess.Accept(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
		close(supReadDone)
	}()

	opened := make(chan struct{})
	sockPath := SSHAgentSocketPath(tmp)
	br, err := ListenSSHAgent(ctx, funcAgentOpener(func(ctx context.Context) (*link.Stream, error) {
		st, err := guestSess.Open(ctx, link.KindAgent, struct{}{})
		if err == nil {
			close(opened)
		}
		return st, err
	}), sockPath, false)
	if err != nil {
		t.Fatalf("ListenSSHAgent: %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		br.Serve(ctx)
	}()

	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial agent socket: %v", err)
	}
	defer conn.Close()

	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OpenAgent")
	}

	// Close the bridge while ctx is still live: Close must cancel/close active
	// connections and join Serve/forward handlers before returning.
	closeDone := make(chan error, 1)
	go func() { closeDone <- br.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung waiting for active connection teardown")
	}

	// Active client connection must be closed by br.Close().
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	if _, err := conn.Read(buf[:]); err == nil {
		t.Fatal("active client connection remained open after br.Close()")
	}
	select {
	case <-supReadDone:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor KindAgent stream stayed open after br.Close()")
	}
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit after br.Close()")
	}
}

func TestRunProxyConnectReadErrorIncludesTryHint(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}()
	t.Setenv("HTTP_PROXY", "http://"+ln.Addr().String())

	err = RunProxyConnect([]string{"github.com", "22"}, bytes.NewReader(nil), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("expected error when proxy closes without responding")
	}
	if !strings.Contains(err.Error(), "Try:") {
		t.Errorf("read response error missing Try: hint: %v", err)
	}
}

func TestWriteGuestSSHProxyConfigQuotesHelperPath(t *testing.T) {
	home := t.TempDir()
	helperPath := "/tmp/my tools/100%'s/init"
	if err := writeGuestSSHProxyConfig(home, helperPath, false); err != nil {
		t.Fatalf("writeGuestSSHProxyConfig: %v", err)
	}
	cfgPath := filepath.Join(home, ".ssh", "config")
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read ~/.ssh/config: %v", err)
	}
	want := "ProxyCommand '/tmp/my tools/100%%'\\''s/init' proxy-connect %h %p"
	if !strings.Contains(string(got), want) {
		t.Fatalf("ssh config = %q, want substring %q", string(got), want)
	}
}

func TestSSHAgentBridgeRejectsExcessConnections(t *testing.T) {
	tmp := testhome.TempDir(t, "sa")
	sockPath := SSHAgentSocketPath(tmp)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	br, err := ListenSSHAgent(ctx, funcAgentOpener(func(ctx context.Context) (*link.Stream, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, context.Canceled
	}), sockPath, false)
	if err != nil {
		t.Fatalf("ListenSSHAgent: %v", err)
	}
	br.sem = make(chan struct{}, 2)
	go br.Serve(ctx)
	defer func() {
		close(release)
		_ = br.Close()
	}()

	c1, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first 2 connections to occupy slots")
		}
	}

	// Third connection exceeds cap and must be closed immediately without calling opener.
	c3, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	if _, rerr := c3.Read(buf[:]); rerr == nil {
		t.Fatal("expected excess SSHAgentBridge connection to be rejected and closed")
	}
	select {
	case <-entered:
		t.Fatal("opener was called for an excess connection past the semaphore limit")
	default:
	}
}
