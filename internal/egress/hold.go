package egress

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

// HoldOutcome is the result of holding an unknown network flow under
// network.unknown = "ask" (isolation spec 7.2).
type HoldOutcome int

const (
	// HoldAllowed means a session or wider rule permitted the flow.
	HoldAllowed HoldOutcome = iota
	// HoldAllowedOnce means a one-shot ("o" / --once) answer permitted this flow.
	HoldAllowedOnce
	// HoldTimedOut means the per-flow hold timer ended before an answer; the
	// held request stays open for network.ask_open.
	HoldTimedOut
	// HoldClientGone means the guest closed or cancelled the connection while
	// waiting; the held request stays open for network.ask_open.
	HoldClientGone
	// HoldRefused means the user refused the held request (or a deny rule matched).
	HoldRefused
	// HoldPaused means ask stopped after 5 refusals in 10 minutes.
	HoldPaused
	// HoldLimit means the session already holds the maximum open requests (128).
	HoldLimit
)

// HoldResult describes how a held flow ended.
type HoldResult struct {
	Outcome HoldOutcome
	Rule    string
	HoldID  string
	snap    *policySnapshot
}

// HoldStateEvent is emitted whenever open held requests or the refusal-pause
// state change so the supervisor can keep manifest status, SessionInfo.Held
// and egress_blocked alerts up to date.
type HoldStateEvent struct {
	Kind         string            `json:"kind"` // "hold_state"
	Revision     uint64            `json:"revision"`
	Opened       bool              `json:"opened,omitempty"`
	OpenedHold   *api.HeldRequest  `json:"opened_hold,omitempty"`
	Held         []api.HeldRequest `json:"held,omitempty"`
	AskPaused    bool              `json:"ask_paused,omitempty"`
	Refusals     int               `json:"refusals,omitempty"`
	RefusalLimit int               `json:"refusal_limit,omitempty"`
}

// HoldSink receives hold state transitions from a HoldManager.
type HoldSink func(HoldStateEvent)

// HoldClock supplies wall time and timers to HoldManager. Tests inject a fake
// clock for deterministic timeout and expiry checks.
type HoldClock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realHoldClock struct{}

func (realHoldClock) Now() time.Time { return time.Now() }
func (realHoldClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// HoldOptions configures a HoldManager. Zero fields use spec 7.2 defaults.
type HoldOptions struct {
	Clock         HoldClock
	OnChange      HoldSink
	RefusalLimit  int
	RefusalWindow time.Duration
	MaxOpen       int
}

type holdKey struct {
	host string
	port int
}

type holdAnswer struct {
	outcome HoldOutcome
	rule    string
	snap    *policySnapshot
}

type openHold struct {
	id         string
	host       string
	port       int
	openedAt   time.Time
	expiresAt  time.Time
	waiters    []chan holdAnswer
	expireStop func() bool
}

func (h *openHold) record() api.HeldRequest {
	dh := grant.FormatHost(h.host)
	rec := api.HeldRequest{
		ID:          h.id,
		Host:        h.host,
		Port:        h.port,
		Waiting:     len(h.waiters),
		OpenedAt:    h.openedAt.UTC(),
		ExpiresAt:   h.expiresAt.UTC(),
		Registrable: dh.Registrable,
	}
	if dh.IsIDN && dh.Unicode != "" && dh.Unicode != dh.ASCII {
		rec.UnicodeHost = dh.Unicode
	}
	return rec
}

const (
	// maxHoldEmitQueue bounds queued HoldStateEvent snapshots when OnChange is
	// slow or backpressured (2x MaxOpenHeldRequests). When full, older
	// non-Opened snapshots are dropped so revision order and Opened alerts hold.
	maxHoldEmitQueue = 2 * api.MaxOpenHeldRequests
	// holdEmitFlushTimeout bounds how long control mutations (AnswerOnce,
	// AnswerSession, Refuse, etc.) wait for the emitter goroutine to deliver
	// the new revision before returning.
	holdEmitFlushTimeout = 100 * time.Millisecond
)

// HoldManager coordinates held requests, flow coalescing, ask_open retention
// and the 5-refusal/10-minute circuit breaker for one session (spec 7.2).
type HoldManager struct {
	engine        *Engine
	clock         HoldClock
	onChange      HoldSink
	refusalLimit  int
	refusalWindow time.Duration
	maxOpen       int

	mu          sync.Mutex
	closed      bool
	revision    uint64
	nextID      uint64
	byKey       map[holdKey]*openHold
	byID        map[string]*openHold
	order       []string
	refusals    []time.Time
	paused      bool
	emitQueue   []HoldStateEvent
	emitStarted bool
	emittedRev  uint64
	emitNotify  chan struct{}

	emitWake chan struct{} // size 1: coalesces wakeups for the single emitLoop goroutine
	closedCh chan struct{}
	emitWG   sync.WaitGroup
}

// NewHoldManager constructs a HoldManager bound to eng.
func NewHoldManager(eng *Engine, opts HoldOptions) *HoldManager {
	clk := opts.Clock
	if clk == nil {
		clk = realHoldClock{}
	}
	limit := opts.RefusalLimit
	if limit <= 0 {
		limit = api.HoldRefusalLimit
	}
	win := opts.RefusalWindow
	if win <= 0 {
		win = api.HoldRefusalWindow
	}
	maxOpen := opts.MaxOpen
	if maxOpen <= 0 {
		maxOpen = api.MaxOpenHeldRequests
	}
	return &HoldManager{
		engine:        eng,
		clock:         clk,
		onChange:      opts.OnChange,
		refusalLimit:  limit,
		refusalWindow: win,
		maxOpen:       maxOpen,
		revision:      1,
		byKey:         map[holdKey]*openHold{},
		byID:          map[string]*openHold{},
		emitNotify:    make(chan struct{}),
		emitWake:      make(chan struct{}, 1), // size 1: coalesces wakeups for emitLoop
		closedCh:      make(chan struct{}),
	}
}

// HoldWaitHint formats the single-line 403 body returned when a flow's hold
// timer expires before an answer (isolation spec 7.2).
func HoldWaitHint(session, host string, port int) string {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if session == "" {
		return fmt.Sprintf("%s: %s waits for an answer. Try: answer in the launcher (p), then run the command again", brand.Name, target)
	}
	return fmt.Sprintf("%s: %s waits for an answer in %s. Try: answer in the launcher (p), then run the command again", brand.Name, target, session)
}

// Wait places a flow for (host, port) onto a held request, coalescing multiple
// flows to the same (host, port) into one held request. It blocks up to the
// per-flow hold timeout (at most 3s when transparent is true), or until the
// held request is answered or ctx is cancelled.
//
// When the per-flow hold ends or ctx cancels, the held request remains open
// with its original ask_open deadline so retries join it or pass after a later
// answer.
func (m *HoldManager) Wait(ctx context.Context, host string, port int, transparent bool) HoldResult {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldRefused, Rule: "hold:closed"}
	}
	now := m.clock.Now()
	m.pruneExpiredLocked(now)
	m.pruneRefusalsLocked(now)
	if m.paused {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldPaused, Rule: "unknown:ask_paused"}
	}

	// Re-check policy under lock so a concurrent allow/once cannot race with
	// opening a new hold.
	if dec := m.engine.DecideForFlow(Request{Host: host, Port: port}); dec.Action == ActionAllow {
		m.mu.Unlock()
		out := HoldAllowed
		if len(dec.Rule) >= 5 && dec.Rule[:5] == "once:" {
			out = HoldAllowedOnce
		}
		return HoldResult{Outcome: out, Rule: dec.Rule, snap: dec.snap}
	} else if !m.engine.AllowsHoldForUnknown(dec) {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldRefused, Rule: dec.Rule}
	}

	key := holdKey{host: host, port: port}
	h, exists := m.byKey[key]
	opened := false
	if !exists {
		if len(m.byID) >= m.maxOpen {
			m.mu.Unlock()
			return HoldResult{Outcome: HoldLimit, Rule: "unknown:ask_limit"}
		}
		m.nextID++
		id := fmt.Sprintf("h%d", m.nextID)
		askOpen := m.engine.AskOpenTimeout()
		h = &openHold{
			id:        id,
			host:      host,
			port:      port,
			openedAt:  now,
			expiresAt: now.Add(askOpen),
		}
		h.expireStop = m.clock.AfterFunc(askOpen, func() { m.expireHold(id) })
		m.byKey[key] = h
		m.byID[id] = h
		m.order = append(m.order, id)
		opened = true
	}

	ch := make(chan holdAnswer, 1)
	h.waiters = append(h.waiters, ch)
	holdID := h.id
	m.revision++
	var openedRec *api.HeldRequest
	if opened {
		r := h.record()
		openedRec = &r
	}
	m.enqueueEmitLocked(m.stateEventLocked(opened, openedRec))

	waitDur := m.engine.HoldTimeout()
	if transparent && waitDur > api.MaxTransparentHoldDur {
		waitDur = api.MaxTransparentHoldDur
	}
	if rem := h.expiresAt.Sub(now); rem < waitDur {
		waitDur = rem
	}
	if waitDur < 0 {
		waitDur = 0
	}
	m.mu.Unlock()

	timeoutCh := make(chan struct{})
	stopTimer := m.clock.AfterFunc(waitDur, func() { close(timeoutCh) })
	defer stopTimer()

	select {
	case ans := <-ch:
		return HoldResult{Outcome: ans.outcome, Rule: ans.rule, HoldID: holdID, snap: ans.snap}
	case <-timeoutCh:
		if ans, ok := m.detachWaiter(holdID, ch); ok {
			return HoldResult{Outcome: ans.outcome, Rule: ans.rule, HoldID: holdID, snap: ans.snap}
		}
		return HoldResult{Outcome: HoldTimedOut, Rule: "unknown:ask", HoldID: holdID}
	case <-ctx.Done():
		if ans, ok := m.detachWaiter(holdID, ch); ok {
			return HoldResult{Outcome: ans.outcome, Rule: ans.rule, HoldID: holdID, snap: ans.snap}
		}
		return HoldResult{Outcome: HoldClientGone, Rule: "unknown:ask", HoldID: holdID}
	}
}

func (m *HoldManager) detachWaiter(holdID string, ch chan holdAnswer) (holdAnswer, bool) {
	m.mu.Lock()
	select {
	case ans := <-ch:
		m.mu.Unlock()
		return ans, true
	default:
	}
	h, ok := m.byID[holdID]
	if !ok {
		m.mu.Unlock()
		return holdAnswer{}, false
	}
	for i, w := range h.waiters {
		if w == ch {
			copy(h.waiters[i:], h.waiters[i+1:])
			h.waiters[len(h.waiters)-1] = nil
			h.waiters = h.waiters[:len(h.waiters)-1]
			if len(h.waiters) == 0 {
				h.waiters = nil
			}
			m.revision++
			m.enqueueEmitLocked(m.stateEventLocked(false, nil))
			m.mu.Unlock()
			return holdAnswer{}, false
		}
	}
	m.mu.Unlock()
	return holdAnswer{}, false
}

// OpenWithoutWaiting opens (or reuses) a held request for (host, port) without
// waiting for an answer, returning HoldTimedOut immediately so the flow ends
// while the held request stays open for ask_open (used when a transparent flow
// already spent its 3s cap waiting on the classifier judge).
func (m *HoldManager) OpenWithoutWaiting(host string, port int) HoldResult {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldRefused, Rule: "hold:closed"}
	}
	now := m.clock.Now()
	m.pruneExpiredLocked(now)
	m.pruneRefusalsLocked(now)
	if m.paused {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldPaused, Rule: "unknown:ask_paused"}
	}
	if dec := m.engine.DecideForFlow(Request{Host: host, Port: port}); dec.Action == ActionAllow {
		m.mu.Unlock()
		out := HoldAllowed
		if len(dec.Rule) >= 5 && dec.Rule[:5] == "once:" {
			out = HoldAllowedOnce
		}
		return HoldResult{Outcome: out, Rule: dec.Rule, snap: dec.snap}
	} else if !m.engine.AllowsHoldForUnknown(dec) {
		m.mu.Unlock()
		return HoldResult{Outcome: HoldRefused, Rule: dec.Rule}
	}
	key := holdKey{host: host, port: port}
	h, exists := m.byKey[key]
	opened := false
	if !exists {
		if len(m.byID) >= m.maxOpen {
			m.mu.Unlock()
			return HoldResult{Outcome: HoldLimit, Rule: "unknown:ask_limit"}
		}
		m.nextID++
		id := fmt.Sprintf("h%d", m.nextID)
		askOpen := m.engine.AskOpenTimeout()
		h = &openHold{
			id:        id,
			host:      host,
			port:      port,
			openedAt:  now,
			expiresAt: now.Add(askOpen),
		}
		h.expireStop = m.clock.AfterFunc(askOpen, func() { m.expireHold(id) })
		m.byKey[key] = h
		m.byID[id] = h
		m.order = append(m.order, id)
		opened = true
	}
	holdID := h.id
	if opened {
		m.revision++
		r := h.record()
		m.enqueueEmitLocked(m.stateEventLocked(true, &r))
	}
	m.mu.Unlock()
	return HoldResult{Outcome: HoldTimedOut, Rule: "unknown:ask", HoldID: holdID}
}

func (m *HoldManager) enqueueEmitLocked(ev HoldStateEvent) {
	if m.onChange == nil || m.closed {
		return
	}
	if len(m.emitQueue) >= maxHoldEmitQueue {
		drop := 0
		for i, queued := range m.emitQueue {
			if !queued.Opened {
				drop = i
				break
			}
		}
		copy(m.emitQueue[drop:], m.emitQueue[drop+1:])
		m.emitQueue[len(m.emitQueue)-1] = HoldStateEvent{}
		m.emitQueue = m.emitQueue[:len(m.emitQueue)-1]
	}
	m.emitQueue = append(m.emitQueue, ev)
	if !m.emitStarted {
		m.emitStarted = true
		m.emitWG.Add(1)
		go m.emitLoop()
	}
	select {
	case m.emitWake <- struct{}{}:
	default:
	}
}

func (m *HoldManager) emitLoop() {
	defer m.emitWG.Done()
	for {
		ev, ok, closed := m.nextEmitEvent()
		if closed {
			return
		}
		if !ok {
			select {
			case <-m.emitWake:
			case <-m.closedCh:
				return
			}
			continue
		}
		m.onChange(ev)
		m.markEmitted(ev.Revision)
	}
}

func (m *HoldManager) nextEmitEvent() (ev HoldStateEvent, ok, closed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return HoldStateEvent{}, false, true
	}
	if len(m.emitQueue) == 0 {
		return HoldStateEvent{}, false, false
	}
	ev = m.emitQueue[0]
	m.emitQueue[0] = HoldStateEvent{}
	m.emitQueue = m.emitQueue[1:]
	if len(m.emitQueue) == 0 {
		m.emitQueue = nil
	}
	return ev, true, false
}

func (m *HoldManager) markEmitted(rev uint64) {
	m.mu.Lock()
	if rev > m.emittedRev {
		m.emittedRev = rev
		close(m.emitNotify)
		m.emitNotify = make(chan struct{})
	}
	m.mu.Unlock()
}
