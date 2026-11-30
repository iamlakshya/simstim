package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/api"
)

type flowKind uint8

const (
	flowSplice flowKind = iota + 1
	flowInterceptConn
	flowInterceptReq
	flowHTTP
	flowGateway
)

// activeFlow represents one live connection, HTTP request, SSE stream, upload
// or upgraded WebSocket tracked by Server so policy changes can evict newly
// refused or newly intercepted flows at once (isolation spec 8.8 step 1).
type activeFlow struct {
	id          uint64
	kind        flowKind
	host        string
	port        int
	addrs       []netip.Addr
	method      string
	path        string
	oneShot     bool
	decidedSnap *policySnapshot

	mu      sync.Mutex
	closed  bool
	cancel  context.CancelFunc
	closers []io.Closer
	evicted *atomic.Bool
}

func (f *activeFlow) addCloser(c io.Closer) {
	if f == nil || c == nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = c.Close()
		return
	}
	f.closers = append(f.closers, c)
	f.mu.Unlock()
}

func (f *activeFlow) evict() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	cancel := f.cancel
	closers := f.closers
	f.closers = nil
	evicted := f.evicted
	f.mu.Unlock()

	if evicted != nil {
		evicted.Store(true)
	}
	if cancel != nil {
		cancel()
	}
	for _, c := range closers {
		_ = c.Close()
	}
}

type flowTracker struct {
	mu    sync.Mutex
	seq   uint64
	flows map[uint64]*activeFlow
}

func newFlowTracker() *flowTracker {
	return &flowTracker{flows: make(map[uint64]*activeFlow)}
}

func (t *flowTracker) register(f *activeFlow) func() {
	if t == nil || f == nil {
		return func() {}
	}
	t.mu.Lock()
	t.seq++
	f.id = t.seq
	t.flows[f.id] = f
	t.mu.Unlock()

	return func() {
		t.mu.Lock()
		delete(t.flows, f.id)
		t.mu.Unlock()
	}
}

func (t *flowTracker) registerIfAllowed(f *activeFlow, eng *Engine, addrs *AddressPolicy) (func(), bool) {
	unreg := t.register(f)
	if shouldEvictFlow(eng, addrs, f) {
		unreg()
		f.evict()
		return func() {}, false
	}
	return unreg, true
}

func (s *Server) addrPolicy() *AddressPolicy {
	if s == nil {
		return nil
	}
	if s.Dialer != nil && s.Dialer.Addrs != nil {
		return s.Dialer.Addrs
	}
	return s.Addrs
}

// registerFlow inserts f into s.flows and immediately re-checks the current
// Engine snapshot so policy swaps published before register cannot be missed.
func (s *Server) registerFlow(f *activeFlow) (func(), bool) {
	if s == nil || s.flows == nil {
		return func() {}, true
	}
	return s.flows.registerIfAllowed(f, s.Engine, s.addrPolicy())
}

func (t *flowTracker) snapshot() []*activeFlow {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	out := make([]*activeFlow, 0, len(t.flows))
	for _, f := range t.flows {
		out = append(out, f)
	}
	t.mu.Unlock()
	return out
}

func (t *flowTracker) closeAll() {
	for _, f := range t.snapshot() {
		f.evict()
	}
}

// CloseDisallowedFlows re-evaluates every active flow against the current
// Engine policy snapshot and immediately closes any flow that is now refused
// or any spliced flow whose host now requires TLS interception (spec 8.8).
func (s *Server) CloseDisallowedFlows() int {
	if s == nil || s.Engine == nil || s.flows == nil {
		return 0
	}
	active := s.flows.snapshot()
	closed := 0
	for _, f := range active {
		if s.shouldEvictFlow(f) {
			f.evict()
			closed++
		}
	}
	if closed > 0 {
		s.closeIdleUpstreamConns()
	}
	return closed
}

func (s *Server) closeIdleUpstreamConns() {
	if s.proxy != nil && s.proxy.Tr != nil {
		s.proxy.Tr.CloseIdleConnections()
	}
	if s.Gateway != nil && s.Gateway.proxy != nil {
		if tr, ok := s.Gateway.proxy.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

// ReloadPolicy parses and atomically swaps cfg into the server's Engine,
// rebuilds the classifier, refreshes host interface addresses and budgets,
// reconciles open holds, and immediately closes any open flow refused or newly
// intercepted by cfg.
func (s *Server) ReloadPolicy(cfg Config) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	genCell := new(atomic.Uint64)
	nextCl, err := s.buildClassifierFor(cfg.Network.Unknown, cfg.Classifier, s.judgeOverride, s.judgeTLS, s.transJudgeWait, genCell)
	if err != nil {
		return err
	}
	prevUnknown := s.Engine.Unknown()
	prevCls := s.Engine.ClassifierConfig()
	if err := s.Engine.Reload(cfg); err != nil {
		if nextCl != nil {
			nextCl.Close()
		}
		return err
	}
	newGen := s.Engine.ReloadGen()
	genCell.Store(newGen)
	s.clearClassifierGrants()
	if s.Addrs != nil {
		s.Addrs.RefreshHostAddrs()
	}
	if s.Dialer != nil && s.Dialer.Addrs != nil && s.Dialer.Addrs != s.Addrs {
		s.Dialer.Addrs.RefreshHostAddrs()
	}
	if s.UploadBudget != nil {
		s.UploadBudget.SetLimit(s.Engine.UploadBudget())
	}
	var nextAC *activeClassifier
	if nextCl != nil {
		nextAC = &activeClassifier{cl: nextCl, gen: newGen}
	}
	s.swapClassifier(nextAC)
	if s.Holds != nil {
		retireClassifyHolds := cfg.Network.Unknown == UnknownClassify &&
			(prevUnknown != UnknownClassify || !classifierConfigEqual(prevCls, s.Engine.ClassifierConfig()))
		s.Holds.ReconcileReload(retireClassifyHolds)
	}
	s.resetClassifierRefusals()
	s.CloseDisallowedFlows()
	s.closeIdleUpstreamConns()
	return nil
}

func (s *Server) shouldEvictFlow(f *activeFlow) bool {
	return shouldEvictFlow(s.Engine, s.addrPolicy(), f)
}

func isOneShotDecision(dec Decision) bool {
	return strings.HasPrefix(dec.Rule, "once:") || strings.HasPrefix(dec.Rule, "classify:")
}

func shouldEvictFlow(eng *Engine, addrs *AddressPolicy, f *activeFlow) bool {
	if eng == nil || f == nil {
		return false
	}
	if len(f.addrs) > 0 {
		if _, err := checkResolvedAddrs(addrs, eng, f.addrs, f.port); err != nil {
			return true
		}
	}
	if f.oneShot && f.decidedSnap != nil && eng.snap.Load() == f.decidedSnap {
		return false
	}
	switch f.kind {
	case flowSplice:
		dec := eng.Decide(Request{Host: f.host, Port: f.port})
		return dec.Action != ActionAllow || dec.Mode == ModeIntercept
	case flowInterceptConn:
		dec := eng.Decide(Request{Host: f.host, Port: f.port})
		return dec.Action != ActionAllow
	case flowInterceptReq, flowHTTP:
		dec := eng.DecideHTTP(Request{
			Host:   f.host,
			Port:   f.port,
			Method: f.method,
			Path:   f.path,
		})
		if dec.Action != ActionAllow {
			return true
		}
		if !eng.NeedsServiceBody(f.host, f.method, f.path) {
			if sdec := eng.CheckServiceRequest(f.host, f.port, f.method, f.path, nil); !sdec.Allowed {
				return true
			}
		}
		return false
	case flowGateway:
		dec := eng.DecideGateway(f.host, f.port)
		return dec.Action != ActionAllow
	default:
		return false
	}
}

// flowHijackWriter wraps an http.ResponseWriter so hijacked WebSocket
// connections are attached to flow and closed immediately on policy eviction.
type flowHijackWriter struct {
	http.ResponseWriter
	flow     *activeFlow
	hijacked *atomic.Bool
}

func (w *flowHijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *flowHijackWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *flowHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("egress: response writer does not support hijack")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("hijack connection: %w", err)
	}
	if w.hijacked != nil {
		w.hijacked.Store(true)
	}
	w.flow.addCloser(conn)
	return conn, rw, nil
}

// ReloadGen returns the monotonic reload generation of the active snapshot.
func (e *Engine) ReloadGen() uint64 {
	return e.snap.Load().reloadGen
}

// AllowsHoldForUnknown reports whether dec is an unknown-destination decision
// that may open or retain a held request (unknown="ask", or unknown="classify"
// with classifier.unsure="ask").
func (e *Engine) AllowsHoldForUnknown(dec Decision) bool {
	if dec.Rule == "unknown:ask" {
		return true
	}
	if dec.Rule == "unknown:classify" {
		return e.ClassifierConfig().Unsure == api.ClassifierUnsureAsk
	}
	return false
}

// AllowIfGen installs a session allow rule only if Engine has not reloaded
// since gen, still has unknown="classify", and does not deny or lock target.
func (e *Engine) AllowIfGen(target string, gen uint64) (*policySnapshot, bool, error) {
	r, err := parseRule(target, false)
	if err != nil {
		return nil, false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if e.reloadGen != gen || cur.unknown != UnknownClassify {
		return nil, false, nil
	}
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return nil, false, fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return nil, false, fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	if denied, _ := matchesAnyLock(cur.denies, r); denied {
		return nil, false, nil
	}
	next := *cur
	next.grants = append(append([]rule(nil), cur.grants...), r)
	e.snap.Store(&next)
	return &next, true, nil
}

// AllowOnceIfGen installs a one-shot allow rule only if Engine has not reloaded
// since gen, still has unknown="classify", and does not deny or lock target.
func (e *Engine) AllowOnceIfGen(target string, count int, gen uint64) (bool, error) {
	if count <= 0 {
		count = 1
	}
	r, err := parseRule(target, false)
	if err != nil {
		return false, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if e.reloadGen != gen || cur.unknown != UnknownClassify {
		return false, nil
	}
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return false, fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return false, fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	if denied, _ := matchesAnyLock(cur.denies, r); denied {
		return false, nil
	}
	e.onceSeq++
	id := fmt.Sprintf("once-%d", e.onceSeq)
	e.onceRules = append(e.onceRules, onceRule{id: id, rule: r, remaining: count})
	return true, nil
}
