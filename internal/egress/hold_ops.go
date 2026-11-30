package egress

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// AnswerOnce answers holdID with "o" (allow once): every flow currently
// waiting on holdID proceeds immediately; when zero flows wait, one --once
// rule is added for the next flow to that host and port (isolation spec 7.2).
func (m *HoldManager) AnswerOnce(holdID string) error {
	m.mu.Lock()
	h, ok := m.byID[holdID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("held request %q is not open. Try: list open requests with policy ls", holdID)
	}
	target := net.JoinHostPort(h.host, strconv.Itoa(h.port))
	if _, err := m.engine.CheckAllowable(target); err != nil {
		m.mu.Unlock()
		return err
	}
	waiters := h.waiters
	if len(waiters) == 0 {
		if err := m.engine.AllowOnce(target, 1); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	m.resetRefusalsLocked()
	h.waiters = nil
	snap := m.engine.snap.Load()
	deliverHoldAnswersLocked(waiters, holdAnswer{outcome: HoldAllowedOnce, rule: "once:" + target, snap: snap})
	m.removeHoldLocked(h)
	rev := m.bumpAndEnqueueLocked()
	m.mu.Unlock()

	m.waitEmitted(rev, holdEmitFlushTimeout)
	return nil
}

// AllowOnceTarget handles `policy allow <target> --once` atomically (spec 7.2):
// for every currently open held request matching target, it releases all
// waiting flows immediately and closes the hold (or, if 0 flows are currently
// waiting in ask_open, closes the hold and adds a 1-use --once rule for the
// retry so it leaves policy ls and never expires as a refusal). When no open
// held request matches target, it adds a standard --once rule with count uses.
func (m *HoldManager) AllowOnceTarget(target string, count int) error {
	r, err := parseRule(target, false)
	if err != nil {
		return err
	}
	if _, err := m.engine.CheckAllowable(target); err != nil {
		return err
	}

	m.mu.Lock()
	var zeroWaiters, withWaiters []*openHold
	for _, id := range m.order {
		h, ok := m.byID[id]
		if !ok || !r.Matches(h.host, h.port) {
			continue
		}
		// Never bypass a deny, lock, or non-holdable policy on this host/port.
		if dec := m.engine.Decide(Request{Host: h.host, Port: h.port}); dec.Action != ActionAllow && !m.engine.AllowsHoldForUnknown(dec) {
			continue
		}
		if len(h.waiters) == 0 {
			zeroWaiters = append(zeroWaiters, h)
		} else {
			withWaiters = append(withWaiters, h)
		}
	}
	for _, h := range zeroWaiters {
		if _, err := m.engine.CheckAllowable(net.JoinHostPort(h.host, strconv.Itoa(h.port))); err != nil {
			m.mu.Unlock()
			return err
		}
	}

	if len(zeroWaiters) == 0 && len(withWaiters) == 0 {
		if aerr := m.engine.AllowOnce(target, count); aerr != nil {
			m.mu.Unlock()
			return aerr
		}
		m.resetRefusalsLocked()
		rev := m.bumpAndEnqueueLocked()
		m.mu.Unlock()
		m.waitEmitted(rev, holdEmitFlushTimeout)
		return nil
	}

	// Process zero-waiter holds first so a concurrent Reload locking one of
	// them never strands waiting flows on earlier matching holds.
	changed := false
	for _, h := range zeroWaiters {
		onceTarget := net.JoinHostPort(h.host, strconv.Itoa(h.port))
		if aerr := m.engine.AllowOnce(onceTarget, 1); aerr != nil {
			rev := m.finishChangeLocked(changed)
			m.mu.Unlock()
			m.waitEmitted(rev, holdEmitFlushTimeout)
			return aerr
		}
		m.removeHoldLocked(h)
		changed = true
	}

	snap := m.engine.snap.Load()
	for _, h := range withWaiters {
		deliverHoldAnswersLocked(h.waiters, holdAnswer{outcome: HoldAllowedOnce, rule: "once:" + r.Raw, snap: snap})
		h.waiters = nil
		m.removeHoldLocked(h)
		changed = true
	}
	if len(m.refusals) > 0 || m.paused {
		m.resetRefusalsLocked()
		changed = true
	}
	rev := m.finishChangeLocked(changed)
	m.mu.Unlock()
	m.waitEmitted(rev, holdEmitFlushTimeout)
	return nil
}

// AnswerSession answers holdID with Enter (allow for this session), adding a
// session allow rule and releasing all waiting flows.
func (m *HoldManager) AnswerSession(holdID string) error {
	m.mu.Lock()
	h, ok := m.byID[holdID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("held request %q is not open. Try: list open requests with policy ls", holdID)
	}
	target := formatHostPortTarget(h.host, h.port)
	if err := m.engine.Allow(target); err != nil {
		m.mu.Unlock()
		return err
	}
	m.resetRefusalsLocked()
	waiters := h.waiters
	h.waiters = nil
	deliverHoldAnswersLocked(waiters, holdAnswer{outcome: HoldAllowed, rule: "grant:" + target})
	m.removeHoldLocked(h)
	rev := m.bumpAndEnqueueLocked()
	m.mu.Unlock()

	m.waitEmitted(rev, holdEmitFlushTimeout)
	return nil
}

// Refuse closes holdID with "x" (refuse), rejecting all waiting flows and
// counting one refusal toward the 5-in-10-minute stop (isolation spec 7.2).
func (m *HoldManager) Refuse(holdID string) error {
	m.mu.Lock()
	h, ok := m.byID[holdID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("held request %q is not open. Try: list open requests with policy ls", holdID)
	}
	waiters := h.waiters
	h.waiters = nil
	deliverHoldAnswersLocked(waiters, holdAnswer{outcome: HoldRefused, rule: "hold:refused"})
	m.removeHoldLocked(h)
	m.recordRefusalLocked(m.clock.Now())
	rev := m.bumpAndEnqueueLocked()
	m.mu.Unlock()

	m.waitEmitted(rev, holdEmitFlushTimeout)
	return nil
}

// ResetRefusals clears the refusal window and unpauses ask mode (called on any
// policy command for the session, spec 7.2).
func (m *HoldManager) ResetRefusals() {
	m.mu.Lock()
	changed := len(m.refusals) > 0 || m.paused
	m.resetRefusalsLocked()
	var rev uint64
	if changed {
		rev = m.bumpAndEnqueueLocked()
	}
	m.mu.Unlock()
	if changed {
		m.waitEmitted(rev, holdEmitFlushTimeout)
	}
}

// ReconcilePolicy resets the refusal count (when resetRefusals is true) and
// resolves any open held requests that the updated policy now allows or
// explicitly denies.
func (m *HoldManager) ReconcilePolicy(resetRefusals bool) {
	m.reconcilePolicy(resetRefusals, false)
}

// ReconcileReload reconciles open holds after a full policy reload, resetting
// refusal counters and optionally retiring any open hold not statically allowed
// (for example when switching into or reconfiguring unknown="classify").
func (m *HoldManager) ReconcileReload(retireUnallowed bool) {
	m.reconcilePolicy(true, retireUnallowed)
}

func (m *HoldManager) reconcilePolicy(resetRefusals, retireUnallowed bool) {
	m.mu.Lock()
	changed := false
	if resetRefusals && (len(m.refusals) > 0 || m.paused) {
		m.resetRefusalsLocked()
		changed = true
	}
	ids := append([]string(nil), m.order...)
	for _, id := range ids {
		h, ok := m.byID[id]
		if !ok {
			continue
		}
		dec := m.engine.Decide(Request{Host: h.host, Port: h.port})
		if dec.Action == ActionAllow {
			deliverHoldAnswersLocked(h.waiters, holdAnswer{outcome: HoldAllowed, rule: dec.Rule})
			h.waiters = nil
			m.removeHoldLocked(h)
			changed = true
			continue
		}
		if retireUnallowed || !m.engine.AllowsHoldForUnknown(dec) {
			deliverHoldAnswersLocked(h.waiters, holdAnswer{outcome: HoldRefused, rule: dec.Rule})
			h.waiters = nil
			m.removeHoldLocked(h)
			changed = true
			continue
		}
		// If a --once rule was added via CLI policy allow --once while this
		// hold has waiting flows, release one flow per available once use.
		for len(h.waiters) > 0 {
			raw, snap, consumed := m.engine.consumeOnce(h.host, h.port)
			if !consumed {
				break
			}
			w := h.waiters[0]
			h.waiters[0] = nil
			h.waiters = h.waiters[1:]
			deliverHoldAnswersLocked([]chan holdAnswer{w}, holdAnswer{outcome: HoldAllowedOnce, rule: "once:" + raw, snap: snap})
			changed = true
			if len(h.waiters) == 0 {
				h.waiters = nil
				m.removeHoldLocked(h)
			}
		}
	}
	var rev uint64
	if changed {
		rev = m.bumpAndEnqueueLocked()
	}
	m.mu.Unlock()

	if changed {
		m.waitEmitted(rev, holdEmitFlushTimeout)
	}
}

// IsPaused reports whether asking is currently paused after hitting the
// refusal limit in the sliding window.
func (m *HoldManager) IsPaused() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneRefusalsLocked(m.clock.Now())
	return m.paused
}

// Snapshot builds the complete bounded PolicySnapshot (v=1, nonzero revision,
// at most 128 held requests, plus effective rules).
func (m *HoldManager) Snapshot() api.PolicySnapshot {
	m.mu.Lock()
	now := m.clock.Now()
	m.pruneExpiredLocked(now)
	m.pruneRefusalsLocked(now)
	lan := m.engine.LAN()
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     m.revision,
		Session:      m.engine.Session(),
		Preset:       string(m.engine.Preset()),
		LAN:          &lan,
		Unknown:      string(m.engine.Unknown()),
		Hold:         m.engine.HoldString(),
		AskOpen:      m.engine.AskOpenString(),
		AskPaused:    m.paused,
		Refusals:     len(m.refusals),
		RefusalLimit: m.refusalLimit,
		Held:         m.heldRecordsLocked(),
		Rules:        m.engine.SnapshotRules(),
	}
	m.mu.Unlock()
	return snap
}

// Close stops all expiry timers, releases any waiting flows, and stops the
// state-event emitter goroutine so shutdown never leaks goroutines.
func (m *HoldManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.closedCh)
	for _, id := range m.order {
		if h, ok := m.byID[id]; ok {
			if h.expireStop != nil {
				h.expireStop()
				h.expireStop = nil
			}
			deliverHoldAnswersLocked(h.waiters, holdAnswer{outcome: HoldRefused, rule: "hold:closed"})
			h.waiters = nil
		}
	}
	clear(m.byID)
	clear(m.byKey)
	m.order = nil
	clear(m.emitQueue)
	m.emitQueue = nil
	m.revision++
	m.mu.Unlock()
	m.emitWG.Wait()
}

func (m *HoldManager) expireHold(id string) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	h, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	waiters := h.waiters
	h.waiters = nil
	deliverHoldAnswersLocked(waiters, holdAnswer{outcome: HoldRefused, rule: "hold:expired"})
	m.removeHoldLocked(h)
	m.recordRefusalLocked(m.clock.Now())
	m.bumpAndEnqueueLocked()
	m.mu.Unlock()
}

func (m *HoldManager) pruneExpiredLocked(now time.Time) bool {
	changed := false
	ids := append([]string(nil), m.order...)
	for _, id := range ids {
		h, ok := m.byID[id]
		if !ok || now.Before(h.expiresAt) {
			continue
		}
		waiters := h.waiters
		h.waiters = nil
		deliverHoldAnswersLocked(waiters, holdAnswer{outcome: HoldRefused, rule: "hold:expired"})
		m.removeHoldLocked(h)
		m.recordRefusalLocked(now)
		changed = true
	}
	if !changed {
		return false
	}
	m.bumpAndEnqueueLocked()
	return true
}

// deliverHoldAnswersLocked publishes ans to each buffered (cap=1) waiter
// channel while m.mu is held so a racing detachWaiter always sees the answer
// atomically instead of observing a removed hold with an empty channel.
func deliverHoldAnswersLocked(waiters []chan holdAnswer, ans holdAnswer) {
	for _, ch := range waiters {
		select {
		case ch <- ans:
		default:
		}
	}
}

func (m *HoldManager) removeHoldLocked(h *openHold) {
	if h.expireStop != nil {
		h.expireStop()
		h.expireStop = nil
	}
	delete(m.byID, h.id)
	delete(m.byKey, holdKey{host: h.host, port: h.port})
	for i, id := range m.order {
		if id == h.id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
}

func (m *HoldManager) recordRefusalLocked(now time.Time) {
	m.pruneRefusalsLocked(now)
	m.refusals = append(m.refusals, now)
	if len(m.refusals) >= m.refusalLimit {
		m.paused = true
	}
}

func (m *HoldManager) pruneRefusalsLocked(now time.Time) {
	cutoff := now.Add(-m.refusalWindow)
	keep := m.refusals[:0]
	for _, t := range m.refusals {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	m.refusals = keep
	m.paused = len(m.refusals) >= m.refusalLimit
}

func (m *HoldManager) resetRefusalsLocked() {
	m.refusals = nil
	m.paused = false
}

func (m *HoldManager) heldRecordsLocked() []api.HeldRequest {
	if len(m.order) == 0 {
		return nil
	}
	out := make([]api.HeldRequest, 0, len(m.order))
	for _, id := range m.order {
		if h, ok := m.byID[id]; ok {
			out = append(out, h.record())
		}
	}
	return out
}

func (m *HoldManager) finishChangeLocked(changed bool) uint64 {
	if !changed {
		return 0
	}
	return m.bumpAndEnqueueLocked()
}

func (m *HoldManager) bumpAndEnqueueLocked() uint64 {
	m.revision++
	m.enqueueEmitLocked(m.stateEventLocked(false, nil))
	return m.revision
}

func (m *HoldManager) stateEventLocked(opened bool, openedRec *api.HeldRequest) HoldStateEvent {
	return HoldStateEvent{
		Kind:         "hold_state",
		Revision:     m.revision,
		Opened:       opened,
		OpenedHold:   openedRec,
		Held:         m.heldRecordsLocked(),
		AskPaused:    m.paused,
		Refusals:     len(m.refusals),
		RefusalLimit: m.refusalLimit,
	}
}

func (m *HoldManager) waitEmitted(targetRev uint64, maxWait time.Duration) {
	if m.onChange == nil || targetRev == 0 || maxWait <= 0 {
		return
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		m.mu.Lock()
		if m.closed || m.emittedRev >= targetRev {
			m.mu.Unlock()
			return
		}
		notify := m.emitNotify
		m.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(maxWait)
		}
		select {
		case <-notify:
		case <-m.closedCh:
			return
		case <-timer.C:
			return
		}
	}
}

// ErrHoldNotFound reports that a referenced opaque hold ID is not open.
var ErrHoldNotFound = errors.New("held request not open")
