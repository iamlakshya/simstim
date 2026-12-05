package guest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	sem      chan struct{}

	closedCh chan struct{}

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
	if microVM && currentEUID() == 0 {
		if err := chownPathFn(path, GuestAgentUID, GuestAgentGID); err != nil {
			_ = ln.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("guest ssh-agent: chown %s: %w", path, err)
		}
	}
	return &SSHAgentBridge{
		opener:   opener,
		path:     path,
		listener: ln,
		sem:      make(chan struct{}, maxLocalSocketConns),
		closedCh: make(chan struct{}),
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
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-b.closedCh:
			serveCancel()
		case <-serveCtx.Done():
		}
	}()
	defer func() {
		serveCancel()
		<-cancelDone
	}()
	stopCtx := context.AfterFunc(ctx, func() { _, _ = b.closeNoWait() })
	defer stopCtx()
	defer b.wg.Wait()

	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		if !acquireConnSlot(b.sem) {
			rejectExcessConn(conn)
			continue
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			releaseConnSlot(b.sem)
			_ = conn.Close()
			return
		}
		b.conns[conn] = struct{}{}
		b.wg.Add(1)
		b.mu.Unlock()
		go func(c net.Conn) {
			defer releaseConnSlot(b.sem)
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
	spliceLinkStream(ctx, client, st, false)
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
	close(b.closedCh)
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
	if r.stopping {
		r.mu.Unlock()
		return "", errors.New("guest ssh-agent: sandbox is shutting down")
	}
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
	if r.stopping {
		r.mu.Unlock()
		_ = br.Close()
		return "", errors.New("guest ssh-agent: sandbox is shutting down")
	}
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
