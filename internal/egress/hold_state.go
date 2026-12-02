package egress

import (
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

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

func (m *HoldManager) pruneExpiredLocked(now time.Time) {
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
		return
	}
	m.bumpAndEnqueueLocked()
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
