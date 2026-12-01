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
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
)

// AgentOpener opens a link.KindAgent stream from the guest to the supervisor's
// in-memory SSH agent (isolation spec 7.9).
type AgentOpener interface {
	OpenAgent(ctx context.Context) (*link.Stream, error)
}

// SSHAgentSocketPath returns the guest Unix socket path for the sandbox's SSH
// agent (/run/<name>/ssh-agent.sock, spec 7.9).
func SSHAgentSocketPath(runDir string) string {
	return filepath.Join(runDir, "ssh-agent.sock")
}

// SSHAgentBridge listens on /run/<name>/ssh-agent.sock inside the guest and
// relays every connection verbatim over a link.KindAgent stream to the
// supervisor's filtering SSH agent. It holds no keys and parses no SSH bytes.
type SSHAgentBridge struct {
	opener   AgentOpener
	path     string
	listener net.Listener

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	done   chan struct{}

	wg sync.WaitGroup
}

// ListenSSHAgent creates and binds the guest SSH agent socket at path.
func ListenSSHAgent(ctx context.Context, opener AgentOpener, path string, microVM bool) (*SSHAgentBridge, error) {
	if opener == nil {
		return nil, errors.New("guest ssh-agent: opener is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("guest ssh-agent: create socket dir: %w", err)
	}
	_ = os.Remove(path)
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("guest ssh-agent: listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("guest ssh-agent: chmod %s: %w", path, err)
	}
	if microVM && os.Geteuid() == 0 {
		_ = os.Chown(path, GuestAgentUID, GuestAgentGID)
	}
	bctx, cancel := context.WithCancel(context.Background())
	return &SSHAgentBridge{
		opener:   opener,
		path:     path,
		listener: ln,
		ctx:      bctx,
		cancel:   cancel,
		conns:    make(map[net.Conn]struct{}),
	}, nil
}

// Path returns the bound Unix socket path.
func (b *SSHAgentBridge) Path() string { return b.path }

// start registers Serve's completion channel before spawning the goroutine so
// Close can always join Serve even if called immediately after start.
func (b *SSHAgentBridge) start(ctx context.Context) {
	b.mu.Lock()
	if b.closed || b.done != nil {
		b.mu.Unlock()
		return
	}
	done := make(chan struct{})
	b.done = done
	b.mu.Unlock()
	go func() {
		defer close(done)
		b.Serve(ctx)
	}()
}

// Serve accepts connections on the agent socket until ctx is cancelled or Close
// is called, then waits for every active connection handler to exit.
func (b *SSHAgentBridge) Serve(ctx context.Context) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	done := b.done
	ownDone := false
	if done == nil {
		done = make(chan struct{})
		b.done = done
		ownDone = true
	}
	b.mu.Unlock()
	if ownDone {
		defer close(done)
	}

	serveCtx, serveCancel := context.WithCancel(ctx)
	defer serveCancel()
	stopCtx := context.AfterFunc(ctx, func() { _, _ = b.closeNoWait() })
	defer stopCtx()
	stopBridge := context.AfterFunc(b.ctx, serveCancel)
	defer stopBridge()
	defer b.wg.Wait()

	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			_ = conn.Close()
			return
		}
		b.conns[conn] = struct{}{}
		b.wg.Add(1)
		b.mu.Unlock()
		go func(c net.Conn) {
			defer b.wg.Done()
			defer b.untrackConn(c)
			b.forward(serveCtx, c)
		}(conn)
	}
}

func (b *SSHAgentBridge) untrackConn(c net.Conn) {
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

func (b *SSHAgentBridge) forward(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()
	octx, ocancel := context.WithTimeout(ctx, 5*time.Second)
	st, err := b.opener.OpenAgent(octx)
	ocancel()
	if err != nil {
		return
	}
	defer func() { _ = st.Close() }()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = st.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(st, client)
		_ = st.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, st)
		if cw, ok := client.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

func (b *SSHAgentBridge) closeNoWait() (chan struct{}, error) {
	b.mu.Lock()
	alreadyClosed := b.closed
	b.closed = true
	conns := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		conns = append(conns, c)
	}
	done := b.done
	b.mu.Unlock()

	if alreadyClosed {
		return done, nil
	}
	b.cancel()
	err := b.listener.Close()
	_ = os.Remove(b.path)
	for _, c := range conns {
		_ = c.Close()
	}
	if errors.Is(err, net.ErrClosed) {
		return done, nil
	}
	if err != nil {
		return done, fmt.Errorf("guest ssh-agent: close listener: %w", err)
	}
	return done, nil
}

// Close stops accepting new connections, closes active client connections,
// removes the socket file, and waits for Serve and all connection handlers to
// finish.
func (b *SSHAgentBridge) Close() error {
	if b == nil {
		return nil
	}
	done, err := b.closeNoWait()
	if done != nil {
		<-done
	}
	b.wg.Wait()
	return err
}

// OpenAgent implements AgentOpener for runner by opening a link.KindAgent
// stream with an empty JSON header (spec 10.2).
func (r *runner) OpenAgent(ctx context.Context) (*link.Stream, error) {
	sess := r.currentSess()
	if sess == nil {
		return nil, errors.New("guest: supervisor link is not connected")
	}
	return sess.Open(ctx, link.KindAgent, struct{}{})
}

func (r *runner) ensureSSHAgent(ctx context.Context) (string, error) {
	r.mu.Lock()
	if r.sshAgent != nil {
		p := r.sshAgent.Path()
		r.mu.Unlock()
		return p, nil
	}
	r.mu.Unlock()

	sockPath := SSHAgentSocketPath(r.runDir)
	br, err := ListenSSHAgent(ctx, r, sockPath, r.opts.MicroVM)
	if err != nil {
		return "", err
	}
	r.mu.Lock()
	if r.sshAgent != nil {
		existing := r.sshAgent.Path()
		r.mu.Unlock()
		_ = br.Close()
		return existing, nil
	}
	r.sshAgent = br
	br.start(ctx)
	r.mu.Unlock()
	return sockPath, nil
}

func (r *runner) closeSSHAgent() {
	r.mu.Lock()
	br := r.sshAgent
	r.sshAgent = nil
	r.mu.Unlock()
	if br != nil {
		_ = br.Close()
	}
}

func withoutEnvVar(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// quoteSSHProxyCommandArg quotes an executable path for OpenSSH ProxyCommand:
// doubling '%' to prevent OpenSSH token expansion, then wrapping in POSIX sh
// single quotes.
func quoteSSHProxyCommandArg(arg string) string {
	escaped := strings.ReplaceAll(arg, "%", "%%")
	return "'" + strings.ReplaceAll(escaped, "'", `'\''`) + "'"
}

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
	body := fmt.Sprintf("Host *\n  ProxyCommand %s proxy-connect %%h %%p\n", quoteSSHProxyCommandArg(helperExe))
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
		_, _ = io.Copy(conn, stdin)
		if cw, ok := conn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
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
