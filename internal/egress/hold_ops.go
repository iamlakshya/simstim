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
	m.resetRefusalsLocked()
	waiters := h.waiters
	h.waiters = nil
	if len(waiters) == 0 {
		if err := m.engine.AllowOnce(target, 1); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	m.removeHoldLocked(h)
	m.revision++
	ev := m.stateEventLocked(false, nil)
	m.mu.Unlock()

	for _, ch := range waiters {
		ch <- holdAnswer{outcome: HoldAllowedOnce, rule: "once:" + target}
	}
	m.emit(ev)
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
	m.removeHoldLocked(h)
	m.revision++
	ev := m.stateEventLocked(false, nil)
	m.mu.Unlock()

	for _, ch := range waiters {
		ch <- holdAnswer{outcome: HoldAllowed, rule: "grant:" + target}
	}
	m.emit(ev)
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
	m.removeHoldLocked(h)
	m.recordRefusalLocked(m.clock.Now())
	m.revision++
	ev := m.stateEventLocked(false, nil)
	m.mu.Unlock()

	for _, ch := range waiters {
		ch <- holdAnswer{outcome: HoldRefused, rule: "hold:refused"}
	}
	m.emit(ev)
	return nil
}

// ResetRefusals clears the refusal window and unpauses ask mode (called on any
// policy command for the session, spec 7.2).
func (m *HoldManager) ResetRefusals() {
	m.mu.Lock()
	changed := len(m.refusals) > 0 || m.paused
	m.resetRefusalsLocked()
	var ev *HoldStateEvent
	if changed {
		m.revision++
		e := m.stateEventLocked(false, nil)
		ev = &e
	}
	m.mu.Unlock()
	if ev != nil {
		m.emit(*ev)
	}
}

// ReconcilePolicy resets the refusal count (when resetRefusals is true) and
// resolves any open held requests that the updated policy now allows or
// explicitly denies.
func (m *HoldManager) ReconcilePolicy(resetRefusals bool) {
	type wake struct {
		waiters []chan holdAnswer
		ans     holdAnswer
	}
	var wakes []wake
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
			wakes = append(wakes, wake{waiters: h.waiters, ans: holdAnswer{outcome: HoldAllowed, rule: dec.Rule}})
			h.waiters = nil
			m.removeHoldLocked(h)
			changed = true
			continue
		}
		if dec.Rule != "unknown:ask" {
			wakes = append(wakes, wake{waiters: h.waiters, ans: holdAnswer{outcome: HoldRefused, rule: dec.Rule}})
			h.waiters = nil
			m.removeHoldLocked(h)
			changed = true
			continue
		}
		// If a --once rule was added via CLI policy allow --once while this
		// hold has waiting flows, release one flow per available once use.
		for len(h.waiters) > 0 {
			raw, consumed := m.engine.consumeOnce(h.host, h.port)
			if !consumed {
				break
			}
			w := h.waiters[0]
			h.waiters = h.waiters[1:]
			wakes = append(wakes, wake{waiters: []chan holdAnswer{w}, ans: holdAnswer{outcome: HoldAllowedOnce, rule: "once:" + raw}})
			changed = true
			if len(h.waiters) == 0 {
				m.removeHoldLocked(h)
			}
		}
	}
	var ev *HoldStateEvent
	if changed {
		m.revision++
		e := m.stateEventLocked(false, nil)
		ev = &e
	}
	m.mu.Unlock()

	for _, w := range wakes {
		for _, ch := range w.waiters {
			ch <- w.ans
		}
	}
	if ev != nil {
		m.emit(*ev)
	}
}

// Snapshot builds the complete bounded PolicySnapshot (v=1, nonzero revision,
// at most 128 held requests, plus effective rules).
func (m *HoldManager) Snapshot() api.PolicySnapshot {
	m.mu.Lock()
	now := m.clock.Now()
	ev := m.pruneExpiredLocked(now)
	m.pruneRefusalsLocked(now)
	snap := api.PolicySnapshot{
		Version:      api.PolicySnapshotVersion,
		Revision:     m.revision,
		Session:      m.engine.Session(),
		Preset:       string(m.engine.Preset()),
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
	if ev != nil {
		m.emit(*ev)
	}
	return snap
}

// Close stops all expiry timers and releases any waiting flows so shutdown
// never leaks goroutines.
func (m *HoldManager) Close() {
	var waiters []chan holdAnswer
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	for _, id := range m.order {
		if h, ok := m.byID[id]; ok {
			if h.expireStop != nil {
				h.expireStop()
			}
			waiters = append(waiters, h.waiters...)
			h.waiters = nil
		}
	}
	clear(m.byID)
	clear(m.byKey)
	m.order = nil
	m.revision++
	m.mu.Unlock()

	for _, ch := range waiters {
		ch <- holdAnswer{outcome: HoldRefused, rule: "hold:closed"}
	}
}

func (m *HoldManager) expireHold(id string) {
	var waiters []chan holdAnswer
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
	waiters = h.waiters
	h.waiters = nil
	m.removeHoldLocked(h)
	m.recordRefusalLocked(m.clock.Now())
	m.revision++
	ev := m.stateEventLocked(false, nil)
	m.mu.Unlock()

	for _, ch := range waiters {
		ch <- holdAnswer{outcome: HoldRefused, rule: "hold:expired"}
	}
	m.emit(ev)
}

func (m *HoldManager) pruneExpiredLocked(now time.Time) *HoldStateEvent {
	changed := false
	ids := append([]string(nil), m.order...)
	for _, id := range ids {
		h, ok := m.byID[id]
		if !ok || now.Before(h.expiresAt) {
			continue
		}
		waiters := h.waiters
		h.waiters = nil
		m.removeHoldLocked(h)
		m.recordRefusalLocked(now)
		for _, ch := range waiters {
			ch <- holdAnswer{outcome: HoldRefused, rule: "hold:expired"}
		}
		changed = true
	}
	if !changed {
		return nil
	}
	m.revision++
	ev := m.stateEventLocked(false, nil)
	return &ev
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

func (m *HoldManager) emit(ev HoldStateEvent) {
	if m.onChange != nil {
		m.onChange(ev)
	}
}

// ErrHoldNotFound reports that a referenced opaque hold ID is not open.
var ErrHoldNotFound = errors.New("held request not open")
