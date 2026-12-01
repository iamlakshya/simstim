package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
)

// Auto port forwarding while attached (decisions 0061 and 0067). Watching
// listening TCP ports on an SSH host forwards each one to 127.0.0.1 on this
// laptop (picking a free local port when the same port is busy) and emits one
// OSC 777 notice per new forward without drawing on the terminal.

const (
	maxAutoForwardedPorts = 32
	// portNoticeBufSize buffers a burst of port-forward notices produced in a
	// single reconcile pass so the forwarder goroutine never blocks on the
	// attach loop's non-blocking send.
	portNoticeBufSize      = 16
	maxPortForwardFailures = 5
	maxPortRetryBackoff    = 60 * time.Second
)

// Test hooks for auto port forwarding.
var (
	attachPortPollInterval   = 2 * time.Second
	attachPortInitialDelay   = 400 * time.Millisecond
	attachPortRetryBase      = 5 * time.Second
	attachForwardBindTimeout = 5 * time.Second
	attachForwardBindPoll    = 50 * time.Millisecond
	attachForwardSettleDelay = 50 * time.Millisecond
	attachPortNow            = time.Now
	attachPortIsFree         = LocalPortFree
	attachPickFreePort       = PickFreeLocalPort
	attachDialForPorts       = func(ctx context.Context, h Host) (*Conn, error) {
		return Dial(ctx, h, false)
	}
	attachSessionPorts = func(ctx context.Context, conn *Conn, id string) ([]Port, error) {
		return conn.Ports(ctx, id)
	}
	attachStartForward = startQuietSSHForward
)

type runningPortForward struct {
	pair       ForwardPair
	ownedGrant bool
	cancel     context.CancelFunc
	done       chan struct{}
	release    func()
}

type portFailure struct {
	attempts  int
	nextRetry time.Time
}

// attachPortForwarder polls a session's listening ports in one goroutine that
// owns conn, active and failed exclusively until cancel stops it.
type attachPortForwarder struct {
	host      Host
	sessionID string
	walled    bool
	onForward func(pair ForwardPair, busy bool)

	cancel context.CancelFunc
	done   chan struct{}

	conn   *Conn
	active map[int]*runningPortForward
	failed map[int]portFailure
}

func forwardPortsEnabled(mode string) bool {
	return !strings.EqualFold(strings.TrimSpace(mode), api.ForwardPortsOff)
}

func (a *attacher) startPortForwarding(ctx context.Context) (<-chan string, func()) {
	if !forwardPortsEnabled(a.o.Settings.Sessions.ForwardPorts) || a.o.Host.SSH == "" || a.o.Session == "" {
		return nil, func() {}
	}
	notices := make(chan string, portNoticeBufSize)
	stop := startAttachPortForwarder(ctx, a.o.Host, a.o.Session, a.walled, func(pair ForwardPair, busy bool) {
		msg := FormatPortForwardNotice(pair, busy)
		select {
		case notices <- msg:
		default:
		}
	})
	return notices, stop
}

func startAttachPortForwarder(ctx context.Context, h Host, sessionID string, walled bool, onForward func(ForwardPair, bool)) func() {
	if h.SSH == "" || sessionID == "" {
		return func() {}
	}
	fctx, cancel := context.WithCancel(ctx)
	f := &attachPortForwarder{
		host:      h,
		sessionID: sessionID,
		walled:    walled,
		onForward: onForward,
		cancel:    cancel,
		done:      make(chan struct{}),
		active:    map[int]*runningPortForward{},
		failed:    map[int]portFailure{},
	}
	go f.run(fctx)
	return func() {
		f.stop()
	}
}

func (f *attachPortForwarder) stop() {
	f.cancel()
	<-f.done
}

func (f *attachPortForwarder) run(ctx context.Context) {
	defer close(f.done)
	defer f.cleanup(ctx)

	if attachPortInitialDelay > 0 {
		timer := time.NewTimer(attachPortInitialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	f.poll(ctx)

	ticker := time.NewTicker(attachPortPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.poll(ctx)
		}
	}
}

func (f *attachPortForwarder) poll(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if f.conn == nil {
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := attachDialForPorts(dctx, f.host)
		dcancel()
		if err != nil {
			DebugLog().Debug("attach port forwarder dial failed", diag.CatKey, diag.CatNet, "host", f.host.Name, "err", err)
			return
		}
		f.conn = c
	}
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	ports, err := attachSessionPorts(pctx, f.conn, f.sessionID)
	pcancel()
	if err != nil {
		DebugLog().Debug("attach port forwarder poll failed", diag.CatKey, diag.CatNet, "session", f.sessionID, "err", err)
		f.conn.Close()
		f.conn = nil
		return
	}
	f.reconcile(ctx, ports)
}

func (f *attachPortForwarder) reconcile(ctx context.Context, ports []Port) {
	wanted := make(map[int]Port, len(ports))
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
	f.pruneStaleForwards(ctx, wanted)
	f.startMissingForwards(ctx, wanted)
}

func (f *attachPortForwarder) pruneStaleForwards(ctx context.Context, wanted map[int]Port) {
	for port := range f.failed {
		if _, keep := wanted[port]; !keep {
			delete(f.failed, port)
		}
	}
	var stale []*runningPortForward
	var revoke []int
	for port, rf := range f.active {
		_, keep := wanted[port]
		exited := forwardExited(rf.done)
		if !keep || exited {
			delete(f.active, port)
			stale = append(stale, rf)
			if rf.ownedGrant {
				revoke = append(revoke, port)
			}
			if keep && exited {
				f.recordFailure(port)
			}
		}
	}
	for _, rf := range stale {
		rf.cancel()
		<-rf.done
		rf.release()
	}
	if len(revoke) > 0 && f.conn != nil {
		revokePortsWithConn(ctx, f.conn, f.sessionID, revoke)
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

func (f *attachPortForwarder) recordFailure(port int) {
	pf := f.failed[port]
	pf.attempts++
	delay := attachPortRetryBase
	for i := 1; i < pf.attempts && delay < maxPortRetryBackoff; i++ {
		delay = min(delay*2, maxPortRetryBackoff)
	}
	pf.nextRetry = attachPortNow().Add(delay)
	f.failed[port] = pf
}

func (f *attachPortForwarder) canRetry(port int) bool {
	pf, failed := f.failed[port]
	if !failed {
		return true
	}
	if pf.attempts >= maxPortForwardFailures {
		return false
	}
	return !attachPortNow().Before(pf.nextRetry)
}

func (f *attachPortForwarder) startMissingForwards(ctx context.Context, wanted map[int]Port) {
	ports := make([]int, 0, len(wanted))
	for port := range wanted {
		if _, exists := f.active[port]; !exists && f.canRetry(port) {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	for _, port := range ports {
		if ctx.Err() != nil {
			return
		}
		if len(f.active) >= maxAutoForwardedPorts {
			DebugLog().Debug("attach port forward limit reached", diag.CatKey, diag.CatNet, "limit", maxAutoForwardedPorts)
			return
		}
		f.startOneForward(ctx, port, wanted[port])
	}
}

func (f *attachPortForwarder) localInUse(port int) bool {
	for _, rf := range f.active {
		if rf.pair.Local == port {
			return true
		}
	}
	return false
}

func (f *attachPortForwarder) chooseLocalPort(ctx context.Context, remote int) (local int, busy, ok bool) {
	if !f.localInUse(remote) && attachPortIsFree(ctx, remote) {
		return remote, false, true
	}
	for range 3 {
		lp := attachPickFreePort(ctx)
		if lp > 0 && !f.localInUse(lp) {
			return lp, true, true
		}
	}
	return 0, true, false
}

func (f *attachPortForwarder) startOneForward(ctx context.Context, port int, p Port) {
	localPort, busy, ok := f.chooseLocalPort(ctx, port)
	if !ok {
		f.recordFailure(port)
		DebugLog().Debug("attach port forward skipped: no free local port", diag.CatKey, diag.CatNet, "port", port)
		return
	}
	pair, ownedGrant, ok := f.preparePair(ctx, p, localPort)
	if !ok {
		f.recordFailure(port)
		return
	}
	childCtx, childCancel := context.WithCancel(ctx)
	done, err := attachStartForward(childCtx, f.host, pair)
	if err != nil {
		childCancel()
		if ownedGrant && f.conn != nil {
			revokePortsWithConn(ctx, f.conn, f.sessionID, []int{port})
		}
		f.recordFailure(port)
		DebugLog().Debug("attach port forward start failed", diag.CatKey, diag.CatNet, "port", port, "err", err)
		return
	}
	if ctx.Err() != nil {
		childCancel()
		<-done
		if ownedGrant && f.conn != nil {
			revokePortsWithConn(ctx, f.conn, f.sessionID, []int{port})
		}
		return
	}
	delete(f.failed, port)
	release := RegisterActiveForward(f.host.Name, f.sessionID, pair.Remote, pair.Local)
	f.active[port] = &runningPortForward{
		pair:       pair,
		ownedGrant: ownedGrant,
		cancel:     childCancel,
		done:       done,
		release:    release,
	}
	if f.onForward != nil {
		f.onForward(pair, busy)
	}
}

func (f *attachPortForwarder) preparePair(ctx context.Context, p Port, localPort int) (ForwardPair, bool, bool) {
	if !f.walled {
		return ForwardPair{
			Local:      localPort,
			RemoteHost: ForwardRemoteHost(p.Address),
			Remote:     p.Port,
		}, false, true
	}
	if f.conn == nil || !f.conn.HasFeature("port.grant") {
		return ForwardPair{}, false, false
	}
	gctx, gcancel := context.WithTimeout(ctx, 5*time.Second)
	grant, err := f.conn.GrantPort(gctx, f.sessionID, p.Port)
	gcancel()
	if err != nil {
		DebugLog().Debug("attach port grant failed", diag.CatKey, diag.CatNet, "port", p.Port, "err", err)
		return ForwardPair{}, false, false
	}
	return ForwardPair{
		Local:        localPort,
		Remote:       p.Port,
		RemoteSocket: grant.Socket,
	}, !grant.AlreadyGranted, true
}

func (f *attachPortForwarder) cleanup(parentCtx context.Context) {
	var revoke []int
	for port, rf := range f.active {
		rf.cancel()
		<-rf.done
		rf.release()
		if rf.ownedGrant {
			revoke = append(revoke, port)
		}
		delete(f.active, port)
	}
	if len(revoke) > 0 {
		if f.conn != nil {
			revokePortsWithConn(parentCtx, f.conn, f.sessionID, revoke)
		} else {
			revokePortsByDial(parentCtx, f.host, f.sessionID, revoke)
		}
	}
	if f.conn != nil {
		f.conn.Close()
		f.conn = nil
	}
}

func revokePortsWithConn(ctx context.Context, conn *Conn, sessionID string, ports []int) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, port := range ports {
		_ = conn.RevokePort(rctx, sessionID, port)
	}
}

func revokePortsByDial(ctx context.Context, h Host, sessionID string, ports []int) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	conn, err := attachDialForPorts(rctx, h)
	if err != nil {
		return
	}
	defer conn.Close()
	for _, port := range ports {
		_ = conn.RevokePort(rctx, sessionID, port)
	}
}

func startQuietSSHForward(ctx context.Context, h Host, pair ForwardPair) (chan struct{}, error) {
	s := NewSSH(ctx, h, false)
	cmd, err := s.Forward(ctx, []ForwardPair{pair})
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
	if err := waitSSHForwardReady(ctx, pair.Local, done); err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return nil, err
	}
	return done, nil
}

// waitSSHForwardReady confirms ssh stayed alive and bound 127.0.0.1:localPort
// before the forwarder records an active marker or emits an OSC 777 notice.
// Checking !attachPortIsFree avoids sending a dummy TCP connection to the dev
// server inside the session.
func waitSSHForwardReady(ctx context.Context, localPort int, done <-chan struct{}) error {
	deadline := time.NewTimer(attachForwardBindTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(attachForwardBindPoll)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return errors.New("ssh port forward exited before binding")
		case <-ctx.Done():
			return fmt.Errorf("ssh port forward cancelled: %w", ctx.Err())
		case <-deadline.C:
			return errors.New("ssh port forward did not bind local port in time")
		case <-ticker.C:
			if attachPortIsFree(ctx, localPort) {
				continue
			}
			settle := time.NewTimer(attachForwardSettleDelay)
			select {
			case <-done:
				settle.Stop()
				return errors.New("ssh port forward exited after port became busy")
			case <-ctx.Done():
				settle.Stop()
				return fmt.Errorf("ssh port forward cancelled: %w", ctx.Err())
			case <-settle.C:
				return nil
			}
		}
	}
}
