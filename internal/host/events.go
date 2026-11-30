package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	eventsLogMaxBytes   = 2 << 20 // 2 MiB before rotating to events.jsonl.1
	defaultEventsLimit  = 100
	maxEventsReadBuffer = 256 << 10
)

var eventsMemMu sync.Mutex

// RecordWatchEvent appends one session or sandbox event to the host's event
// stream (paths.EventsLog) so `events.watch` followers receive it immediately
// without polling (isolation spec 17.6). Errors are ignored so event recording
// never slows or disrupts a running session.
func RecordWatchEvent(ev api.WatchEvent) {
	ev.V = 1
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	if ev.Host == "" {
		ev.Host, _ = os.Hostname()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')

	logPath := paths.EventsLog()
	if err := paths.EnsurePrivateDir(filepath.Dir(logPath)); err != nil {
		return
	}
	eventsMemMu.Lock()
	defer eventsMemMu.Unlock()
	unlock := lockEventsFile(paths.EventsLock())
	defer unlock()

	if st, err := os.Stat(logPath); err == nil && st.Size()+int64(len(b)) > eventsLogMaxBytes {
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}

// ReadWatchEvents returns up to limit recent events from the host's event
// stream, filtered to sessionID when non-empty.
func ReadWatchEvents(sessionID string, limit int) ([]api.WatchEvent, error) {
	if limit <= 0 {
		limit = defaultEventsLimit
	}
	logPath := paths.EventsLog()
	var all []api.WatchEvent
	for _, p := range []string{logPath + ".1", logPath} {
		evs := readEventsFile(p, sessionID)
		all = append(all, evs...)
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

func readEventsFile(path, sessionID string) []api.WatchEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []api.WatchEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8<<10), maxEventsReadBuffer)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev api.WatchEvent
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		if sessionID != "" && ev.Session != sessionID {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// recordHolderStateEvent records a state_changed event for an unwalled holder.
func (h *Holder) recordHolderStateEvent(prev, next, reason string) {
	if h.isGuest() || prev == next {
		return
	}
	RecordWatchEvent(api.WatchEvent{
		Event:   api.EventStateChanged,
		Session: h.id,
		Name:    h.m.Name,
		Agent:   h.m.Agent.Kind,
		State:   next,
		Prev:    prev,
		Reason:  reason,
	})
}

// recordHolderAlertEvent records needs_input, turn_done or oom for an unwalled
// holder. Caller holds h.mu.
func (h *Holder) recordHolderAlertEvent(kind, detail string, code *int, sig string, oom bool, turn time.Duration) {
	if h.isGuest() {
		return
	}
	ev := api.WatchEvent{
		Event:    kind,
		Session:  h.id,
		Name:     h.m.Name,
		Agent:    h.m.Agent.Kind,
		Detail:   detail,
		ExitCode: code,
		Signal:   sig,
		OOM:      oom,
		TurnMS:   turn.Milliseconds(),
	}
	if oom {
		if kind == api.EventOOM {
			ev.Reason = oomChildReason
		} else {
			ev.Reason = "oom"
		}
	}
	RecordWatchEvent(ev)
}

// applyScanSignal folds one passive output signal from h.scan into the
// holder's status state without modifying the stream. The caller holds h.mu.
func (h *Holder) applyScanSignal(s outSignal) {
	switch s {
	case sigTitle:
		if h.scr != nil {
			h.scr.title = h.scan.title
			h.scr.dirty = true
		}
	case sigBell, sigNotify:
		h.needInput = true
	case sigProgressBusy:
		h.busy = true
	case sigProgressDone:
		h.busy = false
	case sigStatus7501:
		ev := h.scan.status7501
		if ev.clear {
			h.osc7501 = oscStatus{}
		} else {
			h.osc7501 = oscStatus{state: ev.state, reason: ev.reason}
		}
	case sigPromptStart, sigPromptEnd:
		if h.osc133.state != StateErrored {
			h.osc133 = oscStatus{state: StateIdle}
		}
	case sigCmdStart:
		h.osc7501 = oscStatus{}
		h.osc133 = oscStatus{state: StateWorking}
	case sigCmdDone:
		h.osc7501 = oscStatus{}
		if h.scan.hasCmdExitCode && h.scan.cmdExitCode != 0 {
			h.osc133 = oscStatus{
				state:  StateErrored,
				reason: fmt.Sprintf("command exited with code %d", h.scan.cmdExitCode),
			}
		} else {
			h.osc133 = oscStatus{state: StateIdle}
		}
	}
}

// clearStatusOnInput clears waiting or error status sequences once a person
// types real input, and clears an OSC 133 prompt mark on Enter so a shell
// without 133;C still reflects subsequent command output. The caller holds h.mu.
func (h *Holder) clearStatusOnInput(p []byte) {
	if h.osc7501.state == StateNeedsInput || h.osc7501.state == StateErrored {
		h.osc7501 = oscStatus{}
	}
	if h.osc133.state == StateErrored || bytes.ContainsAny(p, "\r\n") {
		h.osc133 = oscStatus{}
	}
}

// statusReason selects the displayed reason for a live session state.
func statusReason(state, src, reason string, oom bool) string {
	switch {
	case src == srcMemory:
		return reason
	case state == StateNeedsInput || state == StateErrored:
		if reason != "" {
			return reason
		}
		if oom {
			return oomChildReason
		}
		return ""
	case oom:
		return oomChildReason
	default:
		return ""
	}
}

// recordHolderEndedEvent records ended for an unwalled holder after its final
// manifest save, unless the holder was stopped by a kill/delete request.
func (h *Holder) recordHolderEndedEvent(m Manifest, killed bool, code *int, sig string, oom bool) {
	if h.isGuest() || killed {
		return
	}
	ev := api.WatchEvent{
		Event:    api.EventEnded,
		Session:  h.id,
		Name:     m.Name,
		Agent:    m.Agent.Kind,
		State:    m.Status.State,
		ExitCode: code,
		Signal:   sig,
		OOM:      oom,
	}
	if oom {
		ev.Reason = "oom"
	}
	RecordWatchEvent(ev)
}

// agentState is the session's state from the agent's own signals, without
// the memory warning. The caller holds h.mu.
func (h *Holder) agentState() (state, src, reason string) {
	state, src = StateIdle, "quiet"
	switch {
	case h.ruleState == StateNeedsInput:
		state, src = StateNeedsInput, "screen:"+h.ruleID
	case h.needInput:
		state, src, reason = StateNeedsInput, "notify", h.notifyMsg
	case h.ruleState == StateWorking:
		state, src = StateWorking, "screen:"+h.ruleID
	case h.hookBusy:
		state, src = StateWorking, "hook"
	case h.hookSeen && !h.lastTurnEnd.IsZero() && time.Since(h.lastTurnEnd) < 3*time.Second:
		state, src = StateIdle, "hook"
	case h.osc7501.state != "":
		state, src, reason = h.osc7501.state, api.SourceOSC7501, h.osc7501.reason
	case h.osc133.state != "":
		state, src, reason = h.osc133.state, api.SourceOSC133, h.osc133.reason
	case h.busy:
		state, src = StateWorking, "progress"
	case time.Since(h.lastOut) < 3*time.Second:
		state, src = StateWorking, "output"
	}
	return state, src, reason
}
