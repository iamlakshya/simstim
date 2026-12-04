package host

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	// guestEventQueue buffers guest-init status/activity events so pipe
	// backpressure never stalls h.mu or interactive PTY I/O.
	guestEventQueue = 256
)

// guestEventCloseTimeout bounds how long closeGuestEvents waits for queued
// events to flush before forcing the pipe closed. Tests may shorten it.
var guestEventCloseTimeout = 100 * time.Millisecond

type guestEventMsg struct {
	data      []byte
	critical  bool
	ended     bool
	hasStatus bool
	flush     chan struct{}
}

func isCriticalGuestEvent(evType string) bool {
	return evType == "started" || evType == "start_failed" || evType == "ended"
}

func statusEqual(a, b Status) bool {
	return a.State == b.State &&
		a.Source == b.Source &&
		a.Reason == b.Reason &&
		a.FullScreen == b.FullScreen
}

func ensureGuestEventLoopLocked(g *guestConfig) {
	if g.evStarted {
		return
	}
	g.evWake = make(chan struct{}, 1)
	g.evStop = make(chan struct{})
	g.evDone = make(chan struct{})
	g.evStarted = true
	go writeGuestEventsLoop(g, g.events, g.evWake, g.evStop, g.evDone)
}

func signalGuestEventWakeLocked(g *guestConfig) {
	if g.evWake == nil {
		return
	}
	select {
	case g.evWake <- struct{}{}:
	default:
	}
}

func marshalGuestEvent(sessionID string, ev GuestEvent) ([]byte, bool) {
	if ev.Session == "" {
		ev.Session = sessionID
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, false
	}
	return append(b, '\n'), true
}

func (h *Holder) emitGuest(ev GuestEvent) {
	if h.guest == nil {
		return
	}
	b, ok := marshalGuestEvent(h.id, ev)
	if !ok {
		return
	}
	h.guest.evMu.Lock()
	if h.guest.evClosed || h.guest.events == nil {
		h.guest.evMu.Unlock()
		return
	}
	ensureGuestEventLoopLocked(h.guest)
	msg := guestEventMsg{
		data:     b,
		critical: isCriticalGuestEvent(ev.Type),
		ended:    ev.Type == "ended",
	}
	enqueueGuestEventLocked(h.guest, msg)
	h.guest.evMu.Unlock()
}

// enqueueGuestEventLocked appends msg to g.evQueue while preserving FIFO order.
// When full, critical lifecycle events evict the oldest non-critical entry in
// place (preferring non-status entries so earlier status transitions survive)
// so earlier critical events (such as "started") are never reordered behind
// later events. Returns true when msg was accepted into the queue.
func enqueueGuestEventLocked(g *guestConfig, msg guestEventMsg) bool {
	if len(g.evQueue) < guestEventQueue {
		g.evQueue = append(g.evQueue, msg)
		signalGuestEventWakeLocked(g)
		return true
	}
	if !msg.critical {
		return false
	}
	evictIdx := -1
	statusEvictIdx := -1
	for i, existing := range g.evQueue {
		if existing.critical || existing.flush != nil {
			continue
		}
		if !existing.hasStatus {
			evictIdx = i
			break
		}
		if statusEvictIdx < 0 {
			statusEvictIdx = i
		}
	}
	if evictIdx < 0 {
		evictIdx = statusEvictIdx
	}
	if evictIdx >= 0 {
		copy(g.evQueue[evictIdx:], g.evQueue[evictIdx+1:])
		g.evQueue[len(g.evQueue)-1] = msg
	} else {
		// Lifecycle events are at most a handful per session; keep them in order.
		g.evQueue = append(g.evQueue, msg)
	}
	signalGuestEventWakeLocked(g)
	return true
}

func nextGuestEventLocked(g *guestConfig) (guestEventMsg, bool) {
	popPending := func() (guestEventMsg, bool) {
		if len(g.evPendingAgentID) > 0 {
			b := g.evPendingAgentID
			g.evPendingAgentID = nil
			return guestEventMsg{data: b}, true
		}
		if len(g.evPendingStatus) > 0 {
			b := g.evPendingStatus
			g.evPendingStatus = nil
			g.lastSent = g.evPendingStatusVal
			return guestEventMsg{data: b}, true
		}
		return guestEventMsg{}, false
	}
	if len(g.evQueue) > 0 {
		head := g.evQueue[0]
		if head.ended || head.flush != nil {
			if pending, ok := popPending(); ok {
				return pending, true
			}
		}
		copy(g.evQueue, g.evQueue[1:])
		g.evQueue[len(g.evQueue)-1] = guestEventMsg{}
		g.evQueue = g.evQueue[:len(g.evQueue)-1]
		return head, true
	}
	return popPending()
}

func handleGuestEventMsg(w *os.File, msg guestEventMsg) bool {
	if msg.flush != nil {
		close(msg.flush)
		return true
	}
	_, err := w.Write(msg.data)
	return err == nil
}

func markGuestEventsBroken(g *guestConfig, w *os.File) {
	if g == nil {
		return
	}
	g.evMu.Lock()
	g.evClosed = true
	if g.events == w {
		g.events = nil
	}
	g.evMu.Unlock()
	if w != nil {
		_ = w.Close()
	}
}

func writeGuestEventsLoop(g *guestConfig, w *os.File, wake <-chan struct{}, stop <-chan struct{}, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		default:
		}
		g.evMu.Lock()
		msg, ok := nextGuestEventLocked(g)
		draining := g.evDrain
		g.evMu.Unlock()
		if ok {
			if !handleGuestEventMsg(w, msg) {
				markGuestEventsBroken(g, w)
				return
			}
			continue
		}
		if draining {
			return
		}
		select {
		case <-stop:
			return
		case <-wake:
		}
	}
}

func (h *Holder) flushGuestEvents(timeout time.Duration) {
	if h.guest == nil {
		return
	}
	flushed := make(chan struct{})
	h.guest.evMu.Lock()
	if h.guest.evClosed || !h.guest.evStarted {
		h.guest.evMu.Unlock()
		return
	}
	h.guest.evQueue = append(h.guest.evQueue, guestEventMsg{flush: flushed})
	signalGuestEventWakeLocked(h.guest)
	evDone := h.guest.evDone
	h.guest.evMu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-flushed:
	case <-evDone:
	case <-timer.C:
	}
}

func (h *Holder) emitGuestStart(startErr error) {
	if !h.isGuest() {
		return
	}
	if startErr != nil {
		reason := strings.TrimSpace(startErr.Error())
		if reason == "" {
			reason = "the agent did not start"
		}
		h.emitGuest(GuestEvent{Type: "start_failed", Reason: reason})
		return
	}
	h.mu.Lock()
	ev := GuestEvent{
		Type:      "started",
		HolderPID: os.Getpid(),
		AgentPID:  h.m.Run.AgentPID,
		Cols:      h.m.Term.Cols,
		Rows:      h.m.Term.Rows,
	}
	h.mu.Unlock()
	h.emitGuest(ev)
}

// emitGuestStatus reports a status change to guest init. The caller holds h.mu.
// Enqueues in FIFO order when space is available so status updates stay ahead
// of subsequent alerts; under back-pressure, the latest undelivered status is
// coalesced into a bounded pending slot and lastSent only advances once
// accepted for delivery.
func (h *Holder) emitGuestStatus() {
	if !h.isGuest() || h.exited {
		return
	}
	st := h.m.Status
	h.guest.evMu.Lock()
	if h.guest.evClosed || h.guest.events == nil {
		h.guest.evMu.Unlock()
		return
	}
	if len(h.guest.evPendingStatus) == 0 && statusEqual(st, h.guest.lastSent) {
		h.guest.evMu.Unlock()
		return
	}
	if len(h.guest.evPendingStatus) > 0 && statusEqual(st, h.guest.evPendingStatusVal) {
		h.guest.evMu.Unlock()
		return
	}
	b, ok := marshalGuestEvent(h.id, GuestEvent{
		Type:       "status",
		State:      st.State,
		Source:     st.Source,
		Reason:     st.Reason,
		FullScreen: st.FullScreen,
	})
	if !ok {
		h.guest.evMu.Unlock()
		return
	}
	ensureGuestEventLoopLocked(h.guest)
	if len(h.guest.evPendingStatus) == 0 && enqueueGuestEventLocked(h.guest, guestEventMsg{data: b, hasStatus: true}) {
		h.guest.lastSent = st
	} else {
		h.guest.evPendingStatus = b
		h.guest.evPendingStatusVal = st
		signalGuestEventWakeLocked(h.guest)
	}
	h.guest.evMu.Unlock()
}

// emitGuestAlert reports an agent-side alert to guest init. The caller holds h.mu.
func (h *Holder) emitGuestAlert(kind, detail string, turn time.Duration) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{
		Type:   "alert",
		Kind:   kind,
		Detail: detail,
		TurnNS: int64(turn),
	})
}

// emitGuestAgentID reports a verified agent session ID change. The caller holds
// h.mu. Always retain the latest agent ID in the coalesced pending slot until
// delivery so critical-event eviction on a saturated queue can never discard a
// conversation ID update.
func (h *Holder) emitGuestAgentID(id, source string) {
	if !h.isGuest() {
		return
	}
	b, ok := marshalGuestEvent(h.id, GuestEvent{Type: "agent_id", AgentID: id, IDSource: source})
	if !ok {
		return
	}
	h.guest.evMu.Lock()
	if h.guest.evClosed || h.guest.events == nil {
		h.guest.evMu.Unlock()
		return
	}
	ensureGuestEventLoopLocked(h.guest)
	h.guest.evPendingAgentID = b
	signalGuestEventWakeLocked(h.guest)
	h.guest.evMu.Unlock()
}

func (h *Holder) emitGuestEnded(ended proto.Ended) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{Type: "ended", ExitCode: ended.ExitCode, Signal: ended.Signal})
}

func (h *Holder) emitGuestSetup(code int, hook, kind string) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{Type: "setup", ExitCode: code, Detail: hook, Reason: kind})
}

func (h *Holder) emitGuestSetupOutput(lines []string) {
	if !h.isGuest() || len(lines) == 0 {
		return
	}
	h.emitGuest(GuestEvent{Type: "setup_output", Lines: lines})
}

func (h *Holder) emitGuestResize(cols, rows int) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{Type: "resize", Cols: cols, Rows: rows})
}

func (h *Holder) emitGuestDebug(until *time.Time) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{Type: "debug", DebugUntil: until})
}

// guestActivity throttles activity pings to guest init to at most once per second.
func (h *Holder) guestActivity() {
	if !h.isGuest() {
		return
	}
	now := time.Now()
	h.guest.evMu.Lock()
	if now.Sub(h.guest.lastAct) < time.Second {
		h.guest.evMu.Unlock()
		return
	}
	h.guest.lastAct = now
	h.guest.evMu.Unlock()
	h.emitGuest(GuestEvent{Type: "activity"})
}

func (h *Holder) closeGuestEvents() {
	if h.guest == nil {
		return
	}
	h.guest.evMu.Lock()
	if h.guest.evClosed {
		h.guest.evMu.Unlock()
		return
	}
	h.guest.evClosed = true
	events := h.guest.events
	h.guest.events = nil
	started := h.guest.evStarted
	evStop := h.guest.evStop
	evDone := h.guest.evDone
	if started {
		h.guest.evDrain = true
		signalGuestEventWakeLocked(h.guest)
	}
	h.guest.evMu.Unlock()

	if !started {
		if events != nil {
			_ = events.Close()
		}
		return
	}
	timer := time.NewTimer(guestEventCloseTimeout)
	select {
	case <-evDone:
		timer.Stop()
		if events != nil {
			_ = events.Close()
		}
		return
	case <-timer.C:
	}
	close(evStop)
	if events != nil {
		_ = events.SetWriteDeadline(time.Now())
		_ = events.Close()
	}
	if !waitChanBounded(evDone, guestEventCloseTimeout) && h.log != nil {
		h.log.Warn("guest events writer did not exit before close deadline")
	}
}
