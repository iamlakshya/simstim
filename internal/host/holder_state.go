package host

import (
	"bytes"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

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
