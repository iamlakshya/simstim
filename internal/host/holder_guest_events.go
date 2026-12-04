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
	data     []byte
	critical bool
	flush    chan struct{}
}

func isCriticalGuestEvent(evType string) bool {
	return evType == "started" || evType == "start_failed" || evType == "ended"
}

func (h *Holder) emitGuest(ev GuestEvent) {
	if h.guest == nil {
		return
	}
	if ev.Session == "" {
		ev.Session = h.id
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	h.guest.evMu.Lock()
	if h.guest.evClosed || h.guest.events == nil {
		h.guest.evMu.Unlock()
		return
	}
	if !h.guest.evStarted {
		h.guest.evCh = make(chan guestEventMsg, guestEventQueue)
		h.guest.evDrain = make(chan struct{})
		h.guest.evStop = make(chan struct{})
		h.guest.evDone = make(chan struct{})
		h.guest.evStarted = true
		go writeGuestEventsLoop(h.guest, h.guest.events, h.guest.evCh, h.guest.evDrain, h.guest.evStop, h.guest.evDone)
	}
	msg := guestEventMsg{data: b, critical: isCriticalGuestEvent(ev.Type)}
	enqueueGuestEventLocked(h.guest, msg)
	h.guest.evMu.Unlock()
}

func enqueueGuestEventLocked(g *guestConfig, msg guestEventMsg) {
	select {
	case g.evCh <- msg:
		return
	default:
	}
	if !msg.critical {
		// Consumer is stalled; drop non-terminal updates rather than blocking h.mu or PTY I/O.
		return
	}
	// Terminal lifecycle events ("started", "start_failed", "ended") evict the
	// oldest non-critical queued event while preserving earlier critical events.
	var keep []guestEventMsg
	evicted := false
	for !evicted {
		select {
		case old := <-g.evCh:
			if !old.critical && old.flush == nil {
				evicted = true
			} else {
				keep = append(keep, old)
			}
		default:
			evicted = true
		}
	}
	for _, k := range keep {
		select {
		case g.evCh <- k:
		default:
		}
	}
	select {
	case g.evCh <- msg:
	default:
	}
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

func writeGuestEventsLoop(g *guestConfig, w *os.File, ch <-chan guestEventMsg, drain, stop <-chan struct{}, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		case msg := <-ch:
			if !handleGuestEventMsg(w, msg) {
				markGuestEventsBroken(g, w)
				return
			}
		case <-drain:
			for {
				select {
				case <-stop:
					return
				case msg := <-ch:
					if !handleGuestEventMsg(w, msg) {
						markGuestEventsBroken(g, w)
						return
					}
				default:
					return
				}
			}
		}
	}
}

func (h *Holder) flushGuestEvents(timeout time.Duration) {
	if h.guest == nil {
		return
	}
	h.guest.evMu.Lock()
	if h.guest.evClosed || !h.guest.evStarted {
		h.guest.evMu.Unlock()
		return
	}
	evCh := h.guest.evCh
	evDone := h.guest.evDone
	h.guest.evMu.Unlock()

	flushed := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case evCh <- guestEventMsg{flush: flushed}:
	case <-evDone:
		return
	case <-timer.C:
		return
	}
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
func (h *Holder) emitGuestStatus() {
	if !h.isGuest() || h.exited {
		return
	}
	st := h.m.Status
	if st.State == h.guest.lastSent.State &&
		st.Source == h.guest.lastSent.Source &&
		st.Reason == h.guest.lastSent.Reason &&
		st.FullScreen == h.guest.lastSent.FullScreen {
		return
	}
	h.guest.lastSent = st
	h.emitGuest(GuestEvent{
		Type:       "status",
		State:      st.State,
		Source:     st.Source,
		Reason:     st.Reason,
		FullScreen: st.FullScreen,
	})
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

// emitGuestAgentID reports a verified agent session ID change. The caller holds h.mu.
func (h *Holder) emitGuestAgentID(id, source string) {
	if !h.isGuest() {
		return
	}
	h.emitGuest(GuestEvent{Type: "agent_id", AgentID: id, IDSource: source})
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
	evDrain := h.guest.evDrain
	evStop := h.guest.evStop
	evDone := h.guest.evDone
	if started {
		close(evDrain)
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
