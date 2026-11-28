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
)

type funcAgentOpener func(ctx context.Context) (*link.Stream, error)

func (f funcAgentOpener) OpenAgent(ctx context.Context) (*link.Stream, error) { return f(ctx) }

func TestSSHAgentBridgeRelaysBytesAndCleansUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Short path for Unix socket compatibility on Darwin.
	tmp, err := os.MkdirTemp("/tmp", "gssh-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })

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
	writeGuestSSHProxyConfig(home, helperPath, false)
	cfgPath := filepath.Join(home, ".ssh", "config")
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read ~/.ssh/config: %v", err)
	}
	if !strings.Contains(string(got), "ProxyCommand "+helperPath+" proxy-connect %h %p") {
		t.Fatalf("unexpected ssh config:\n%s", string(got))
	}

	// Existing ~/.ssh/config must not be overwritten.
	custom := "Host *\n  User custom\n"
	if err := os.WriteFile(cfgPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	writeGuestSSHProxyConfig(home, "/other/helper", false)
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != custom {
		t.Fatalf("existing ~/.ssh/config overwritten: %q", string(after))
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
	}
	if !strings.Contains(stderr.String(), "denied") {
		t.Errorf("stderr = %q, want denied", stderr.String())
	}
}
