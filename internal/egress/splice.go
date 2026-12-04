package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/link"
)

type closeWriter interface {
	CloseWrite() error
}

// runSpliceTunnel dials a checked upstream address, registers the flow before
// charging any buffered replay bytes, optionally writes HTTP 200 or 403 on
// non-443 CONNECT, splices bytes bidirectionally under UploadBudget, and emits
// one audit event for the flow.
func (s *Server) runSpliceTunnel(
	ctx context.Context,
	clientConn net.Conn,
	addrs []netip.Addr,
	host string,
	port int,
	method string,
	dec Decision,
	replay []byte,
	sendHTTPResponses bool,
) {
	upstream, dialedAddr, err := s.Dialer.DialChecked(ctx, addrs, port)
	if err != nil {
		if sendHTTPResponses {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+err.Error()+"\n")
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: method,
			Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
		})
		return
	}
	defer func() { _ = upstream.Close() }()

	flowCtx, flowCancel := context.WithCancel(ctx)
	defer flowCancel()
	closers := []io.Closer{upstream}
	if !sendHTTPResponses {
		closers = append(closers, clientConn)
	}
	flow := &activeFlow{
		kind:        flowSplice,
		host:        host,
		port:        port,
		addrs:       []netip.Addr{dialedAddr},
		oneShot:     isOneShotDecision(dec),
		explicitIP:  decisionAllowsExplicitIP(dec),
		decidedSnap: dec.snap,
		cancel:      flowCancel,
		closers:     closers,
	}
	unregister, allowed := s.registerFlow(flow)
	if !allowed {
		curDec := s.Engine.Decide(Request{Host: host, Port: port, Method: method})
		rule, why := "policy_update", "denied by policy update"
		body := s.denyBody(host, port, curDec)
		if curDec.Action != ActionAllow {
			if curDec.Rule != "" {
				rule = curDec.Rule
			}
			if curDec.Why != "" {
				why = curDec.Why
			}
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: method,
			Status: http.StatusForbidden, Rule: rule, Decision: string(ActionDeny), Why: why,
		})
		if sendHTTPResponses {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+body+"\n")
		}
		return
	}
	defer unregister()
	if sendHTTPResponses {
		flow.addCloser(clientConn)
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
	}
	if len(replay) > 0 {
		if _, exceeded, used, limit := s.UploadBudget.Consume(host, int64(len(replay))); exceeded {
			s.auditUploadBudget(host, port, string(ModeSplice), method, "", 0, 0, used, limit)
			return
		}
		if _, err := upstream.Write(replay); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: method,
				Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
			})
			return
		}
	}
	up, down, budgetHit, copyErr := spliceConnsWithBudget(flowCtx, clientConn, upstream, host, s.UploadBudget)
	totalUp := int64(len(replay)) + up
	if budgetHit {
		_, used, limit, _ := s.UploadBudget.Remaining(host)
		s.auditUploadBudget(host, port, string(ModeSplice), method, "", totalUp, down, used, limit)
		return
	}
	if copyErr != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: method,
			Status: http.StatusBadGateway, Up: totalUp, Down: down,
			Rule: dec.Rule, Decision: "error", Why: copyErr.Error(),
		})
		return
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: method,
		Status: http.StatusOK, Up: totalUp, Down: down,
		Rule: dec.Rule, Decision: auditDecision(dec),
	})
}

// spliceConnsWithBudget copies bytes bidirectionally while enforcing host's
// rolling upload budget when budget is non-nil and has a positive limit.
// It propagates half-closes when the connections support CloseWrite so
// protocols that rely on EOF work cleanly, and returns any unexpected
// transport error after terminating the peer direction.
func spliceConnsWithBudget(ctx context.Context, client, upstream net.Conn, host string, budget *UploadBudget) (up, down int64, budgetHit bool, copyErr error) {
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()
	var (
		wg               sync.WaitGroup
		upErr            error
		downErr          error
		upClosedUpstream atomic.Bool
		downClosedClient atomic.Bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if budget != nil && budget.Limit() > 0 && host != "" {
			up, budgetHit, upErr = copyUpWithBudget(upstream, client, host, budget)
			if budgetHit {
				_ = client.Close()
				_ = upstream.Close()
				return
			}
		} else {
			up, upErr = io.Copy(upstream, client)
		}
		if upErr != nil {
			if isGuestLinkClose(upErr) {
				upErr = nil
				upClosedUpstream.Store(true)
				_ = upstream.Close()
				return
			}
			_ = client.Close()
			_ = upstream.Close()
			return
		}
		if cw, ok := upstream.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			upClosedUpstream.Store(true)
			_ = upstream.Close()
		}
	}()
	go func() {
		defer wg.Done()
		down, downErr = io.Copy(client, upstream)
		if downErr != nil {
			if isGuestLinkClose(downErr) {
				downErr = nil
				downClosedClient.Store(true)
				_ = client.Close()
				return
			}
			_ = client.Close()
			_ = upstream.Close()
			return
		}
		if cw, ok := client.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			downClosedClient.Store(true)
			_ = client.Close()
		}
	}()
	wg.Wait()
	_ = client.Close()
	_ = upstream.Close()
	if budgetHit {
		return up, down, true, nil
	}
	return up, down, false, pickSpliceCopyErr(ctx, upErr, downErr, upClosedUpstream.Load(), downClosedClient.Load())
}

func isExpectedSpliceClose(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}

func isGuestLinkClose(err error) bool {
	return errors.Is(err, link.ErrPeerClosed) || errors.Is(err, link.ErrRefused) || errors.Is(err, link.ErrLinkClosed)
}

func pickSpliceCopyErr(ctx context.Context, upErr, downErr error, upClosedUpstream, downClosedClient bool) error {
	if upErr != nil && downClosedClient && isExpectedSpliceClose(upErr) {
		upErr = nil
	}
	if downErr != nil && upClosedUpstream && isExpectedSpliceClose(downErr) {
		downErr = nil
	}
	if ctx.Err() != nil {
		if upErr != nil && isExpectedSpliceClose(upErr) {
			upErr = nil
		}
		if downErr != nil && isExpectedSpliceClose(downErr) {
			downErr = nil
		}
	}
	if upErr != nil && !isExpectedSpliceClose(upErr) {
		return upErr
	}
	if downErr != nil && !isExpectedSpliceClose(downErr) {
		return downErr
	}
	if upErr != nil {
		return upErr
	}
	return downErr
}

// streamListenerBuffer holds twice link.DefaultMaxSupervisorStreams (32)
// accepted connections so serveLink can enqueue without blocking on
// net/http.Server Accept scheduling.
const streamListenerBuffer = 64

// streamListener adapts accepted link streams (or any net.Conn) into a
// net.Listener so net/http.Server and goproxy run without opening any network
// port on the host (decision 0030).
type streamListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	mu     sync.RWMutex // RLock held by Enqueue; Lock held by Close after closing closed
	once   sync.Once
}

type listenerAddr string

func (a listenerAddr) Network() string { return "link" }
func (a listenerAddr) String() string  { return string(a) }

func newStreamListener(name string) *streamListener {
	return &streamListener{
		addr:   listenerAddr(name),
		conns:  make(chan net.Conn, streamListenerBuffer),
		closed: make(chan struct{}),
	}
}

// Enqueue hands a new connection to the http.Server running on this listener.
func (l *streamListener) Enqueue(c net.Conn) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	select {
	case <-l.closed:
		return net.ErrClosed
	default:
	}
	select {
	case <-l.closed:
		return net.ErrClosed
	case l.conns <- c:
		return nil
	}
}

// Accept returns the next enqueued connection.
func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close stops accepting new connections and drains any queued ones.
func (l *streamListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		// Wait for all in-flight Enqueue calls to exit before draining l.conns
		// so no connection can be sent after the drain finishes.
		l.mu.Lock()
		defer l.mu.Unlock()
		for {
			select {
			case c := <-l.conns:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

// Addr reports a synthetic link address.
func (l *streamListener) Addr() net.Addr { return l.addr }
