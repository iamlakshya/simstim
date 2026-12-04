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

	"github.com/iamlakshya/simstim/internal/egress/classify"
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
	tunnelRule  string
	gwGrants    []string
	gwSearch    bool
	oneShot     bool
	explicitIP  bool
	decidedSnap *policySnapshot

	mu      sync.Mutex
	closed  bool
	cancel  context.CancelFunc
	closers []io.Closer
	evicted *atomic.Bool
}

func (f *activeFlow) setCancel(cancel context.CancelFunc) {
	if f == nil || cancel == nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		cancel()
		return
	}
	f.cancel = cancel
	f.mu.Unlock()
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

func (t *flowTracker) registerIfAllowed(f *activeFlow, eng *Engine, addrs *AddressPolicy, cl *classify.Classifier) (func(), bool) {
	unreg := t.register(f)
	if shouldEvictFlow(eng, addrs, cl, f) {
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
	return s.flows.registerIfAllowed(f, s.Engine, s.addrPolicy(), s.classifier())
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
	s.closeIdleUpstreamConns()
	return closed
}

func (s *Server) closeIdleUpstreamConns() {
	if s.proxy != nil && s.proxy.Tr != nil {
		s.proxy.Tr.CloseIdleConnections()
	}
	if s.Gateway != nil {
		s.Gateway.Close()
	}
}

// ReloadPolicy parses and atomically swaps cfg into the server's Engine,
// rebuilds the classifier, refreshes host interface addresses and budgets,
// reconciles open holds, and immediately closes any open flow refused or newly
// intercepted by cfg.
func (s *Server) ReloadPolicy(cfg Config) error {
	return s.ReloadPolicyWithGrants(cfg, nil)
}

// ReloadPolicyWithGrants atomically swaps cfg and timed session grants into
// the server's Engine before updating the classifier, holds and active flows.
// If cfg or any grant fails validation or lock checks, the previous policy
// stays active unchanged.
func (s *Server) ReloadPolicyWithGrants(cfg Config, grants []TargetArgs) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	genCell := new(atomic.Uint64)
	nextCl, err := s.buildClassifierFor(cfg.Network.Unknown, cfg.Classifier, s.judgeOverride, s.judgeTLS, s.transJudgeWait, genCell)
	if err != nil {
		return err
	}
	prevUnknown := s.Engine.Unknown()
	prevCls := s.Engine.ClassifierConfig()
	if err := s.Engine.ReloadWithGrants(cfg, grants); err != nil {
		if nextCl != nil {
			nextCl.Close()
		}
		return err
	}
	newGen := s.Engine.ReloadGen()
	genCell.Store(newGen)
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
	return shouldEvictFlow(s.Engine, s.addrPolicy(), s.classifier(), f)
}

func isOneShotDecision(dec Decision) bool {
	return strings.HasPrefix(dec.Rule, "once:") || strings.HasPrefix(dec.Rule, "classify:")
}

func pushGrantDenied(eng *Engine, host, method, canonPath string) bool {
	if eng == nil || !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	repoPath, isPush := ExtractGitReceivePackRepo(canonPath)
	return isPush && !eng.IsPushAllowed(host, repoPath)
}

func shouldEvictFlow(eng *Engine, addrs *AddressPolicy, cl *classify.Classifier, f *activeFlow) bool {
	if eng == nil || f == nil {
		return false
	}
	oneShotUnchanged := f.oneShot && f.decidedSnap != nil && eng.snap.Load() == f.decidedSnap
	if len(f.addrs) > 0 {
		if _, err := checkResolvedAddrs(addrs, eng, f.addrs, f.port, f.explicitIP && oneShotUnchanged); err != nil {
			return true
		}
	}
	if oneShotUnchanged {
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
		return shouldEvictHTTPFlow(eng, cl, f)
	case flowGateway:
		return shouldEvictGatewayFlow(eng, f)
	default:
		return false
	}
}

func shouldEvictHTTPFlow(eng *Engine, cl *classify.Classifier, f *activeFlow) bool {
	dec := eng.DecideHTTP(Request{
		Host:   f.host,
		Port:   f.port,
		Method: f.method,
		Path:   f.path,
	})
	if dec.Action != ActionAllow {
		return true
	}
	if _, denied := classifierPathDeny(eng, cl, f.host, f.method, f.path, dec.Rule, f.tunnelRule); denied {
		return true
	}
	if pushGrantDenied(eng, f.host, f.method, f.path) {
		return true
	}
	if !eng.NeedsServiceBody(f.host, f.method, f.path) {
		if sdec := eng.CheckServiceRequest(f.host, f.port, f.method, f.path, nil); !sdec.Allowed {
			return true
		}
	}
	return false
}

func shouldEvictGatewayFlow(eng *Engine, f *activeFlow) bool {
	dec := eng.DecideGateway(f.host, f.port, f.method, f.path)
	if dec.Action != ActionAllow {
		return true
	}
	for _, grant := range f.gwGrants {
		if !eng.ToolAllowed(f.host, grant) {
			return true
		}
	}
	return f.gwSearch && eng.Preset() == PresetLocked && !eng.ToolAllowed(f.host, ToolGrantWebSearch)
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
