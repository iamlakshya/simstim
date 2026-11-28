package cli

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/diag"
)

// Auto port forwarding for `<brand> <agent>` (decision 0061). While attached,
// listening TCP ports in the session are forwarded to the same ports on
// 127.0.0.1 on this machine, reusing the session port list and SSH local
// forwarding, without writing to stdout or stderr while the agent owns the
// terminal.

var (
	agentPortPollInterval = 2 * time.Second
	agentPortInitialDelay = 400 * time.Millisecond
	agentPortIsFree       = free
	agentDialForPorts     = func(ctx context.Context, h client.Host) (*client.Conn, error) {
		return client.Dial(ctx, h, false)
	}
	agentStartForward = startQuietSSHForward
)

type runningPortForward struct {
	pair       client.ForwardPair
	ownedGrant bool
	cancel     context.CancelFunc
	done       chan struct{}
}

type agentPortForwarder struct {
	host      client.Host
	sessionID string
	walled    bool

	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	active map[int]*runningPortForward
}

// startAgentPortForwarder begins watching sessionID on h for listening TCP
// ports and forwarding each to the same port on 127.0.0.1 until stop is called.
// Non-SSH hosts return a no-op stop function.
func startAgentPortForwarder(ctx context.Context, h client.Host, sessionID string, walled bool) func() {
	if h.SSH == "" || sessionID == "" {
		return func() {}
	}
	fctx, cancel := context.WithCancel(ctx)
	f := &agentPortForwarder{
		host:      h,
		sessionID: sessionID,
		walled:    walled,
		cancel:    cancel,
		done:      make(chan struct{}),
		active:    map[int]*runningPortForward{},
	}
	go f.run(fctx)
	return func() {
		f.stop(ctx)
	}
}

func (f *agentPortForwarder) run(ctx context.Context) {
	defer close(f.done)

	var conn *client.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()

	poll := func() {
		if ctx.Err() != nil {
			return
		}
		if conn == nil {
			dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
			c, err := agentDialForPorts(dctx, f.host)
			dcancel()
			if err != nil {
				client.DebugLog().Debug("agent port forwarder dial failed", diag.CatKey, diag.CatNet, "host", f.host.Name, "err", err)
				return
			}
			conn = c
		}
		pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
		ports, err := sessionPorts(pctx, conn, f.sessionID)
		pcancel()
		if err != nil {
			client.DebugLog().Debug("agent port forwarder poll failed", diag.CatKey, diag.CatNet, "session", f.sessionID, "err", err)
			conn.Close()
			conn = nil
			return
		}
		f.reconcile(ctx, conn, ports)
	}

	if agentPortInitialDelay > 0 {
		timer := time.NewTimer(agentPortInitialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	poll()

	ticker := time.NewTicker(agentPortPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

func (f *agentPortForwarder) reconcile(ctx context.Context, conn *client.Conn, ports []client.Port) {
	wanted := make(map[int]client.Port, len(ports))
	for _, p := range ports {
		if p.Port < 1 || p.Port > 65535 {
			continue
		}
		// On a walled session, supervisor.mergePorts still reports granted ports
		// with Claimed=false after the guest process stops listening. Only forward
		// ports currently claimed by a guest listener so stopped servers tear down
		// and revoke cleanly while attached.
		if f.walled && !p.Claimed {
			continue
		}
		if _, dup := wanted[p.Port]; !dup {
			wanted[p.Port] = p
		}
	}
	f.pruneStaleForwards(ctx, conn, wanted)
	f.startMissingForwards(ctx, conn, wanted)
}

func (f *agentPortForwarder) pruneStaleForwards(ctx context.Context, conn *client.Conn, wanted map[int]client.Port) {
	var stale []*runningPortForward
	var revoke []int
	f.mu.Lock()
	for port, rf := range f.active {
		if _, keep := wanted[port]; !keep || forwardExited(rf.done) {
			delete(f.active, port)
			stale = append(stale, rf)
			if rf.ownedGrant {
				revoke = append(revoke, port)
			}
		}
	}
	f.mu.Unlock()

	for _, rf := range stale {
		rf.cancel()
		<-rf.done
	}
	if len(revoke) > 0 && conn != nil {
		revokeWithConn(ctx, conn, f.sessionID, revoke)
	}
}

func forwardExited(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (f *agentPortForwarder) startMissingForwards(ctx context.Context, conn *client.Conn, wanted map[int]client.Port) {
	for port, p := range wanted {
		if ctx.Err() != nil {
			return
		}
		if f.hasActive(port) {
			continue
		}
		if !agentPortIsFree(ctx, port) {
			client.DebugLog().Debug("agent port forward skipped: local port busy", diag.CatKey, diag.CatNet, "port", port)
			continue
		}
		f.startOneForward(ctx, conn, port, p)
	}
}

func (f *agentPortForwarder) hasActive(port int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, exists := f.active[port]
	return exists
}

func (f *agentPortForwarder) startOneForward(ctx context.Context, conn *client.Conn, port int, p client.Port) {
	pair, ownedGrant, ok := f.preparePair(ctx, conn, p)
	if !ok {
		return
	}
	childCtx, childCancel := context.WithCancel(ctx)
	done, err := agentStartForward(childCtx, f.host, pair)
	if err != nil {
		childCancel()
		if ownedGrant && conn != nil {
			revokeWithConn(ctx, conn, f.sessionID, []int{port})
		}
		client.DebugLog().Debug("agent port forward start failed", diag.CatKey, diag.CatNet, "port", port, "err", err)
		return
	}
	rf := &runningPortForward{
		pair:       pair,
		ownedGrant: ownedGrant,
		cancel:     childCancel,
		done:       done,
	}
	f.mu.Lock()
	if ctx.Err() != nil {
		f.mu.Unlock()
		childCancel()
		<-done
		if ownedGrant && conn != nil {
			revokeWithConn(ctx, conn, f.sessionID, []int{port})
		}
		return
	}
	f.active[port] = rf
	f.mu.Unlock()
}

func (f *agentPortForwarder) preparePair(ctx context.Context, conn *client.Conn, p client.Port) (client.ForwardPair, bool, bool) {
	if !f.walled {
		return client.ForwardPair{
			Local:      p.Port,
			RemoteHost: remoteHost(p.Address),
			Remote:     p.Port,
		}, false, true
	}
	if conn == nil || !conn.HasFeature("port.grant") {
		return client.ForwardPair{}, false, false
	}
	gctx, gcancel := context.WithTimeout(ctx, 5*time.Second)
	grant, err := conn.GrantPort(gctx, f.sessionID, p.Port)
	gcancel()
	if err != nil {
		client.DebugLog().Debug("agent port grant failed", diag.CatKey, diag.CatNet, "port", p.Port, "err", err)
		return client.ForwardPair{}, false, false
	}
	return client.ForwardPair{
		Local:        p.Port,
		Remote:       p.Port,
		RemoteSocket: grant.Socket,
	}, !grant.AlreadyGranted, true
}

func (f *agentPortForwarder) stop(parentCtx context.Context) {
	f.cancel()
	<-f.done

	f.mu.Lock()
	rfs := make([]*runningPortForward, 0, len(f.active))
	var revoke []int
	for port, rf := range f.active {
		rfs = append(rfs, rf)
		if rf.ownedGrant {
			revoke = append(revoke, port)
		}
		delete(f.active, port)
	}
	f.mu.Unlock()

	for _, rf := range rfs {
		rf.cancel()
		<-rf.done
	}
	if len(revoke) > 0 {
		revokeForwardGrants(parentCtx, f.host, f.sessionID, revoke)
	}
}

func startQuietSSHForward(ctx context.Context, h client.Host, pair client.ForwardPair) (chan struct{}, error) {
	s := client.NewSSH(ctx, h, false)
	cmd, err := s.Forward(ctx, []client.ForwardPair{pair})
	if err != nil {
		return nil, err
	}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start port forward: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	return done, nil
}
