package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

func (w *wizard) setupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if w.setupCtx != nil {
		return w.setupCtx(ctx)
	}
	return context.WithTimeout(ctx, 90*time.Second)
}

func (w *wizard) owns(owner *wizard, seq int) bool { return owner == w && seq == w.seq }
func (w *wizard) takeConn() Conn                   { c := w.conn; w.conn = nil; return c }

func (w *wizard) finishOp() {
	if w.cancel != nil {
		w.cancel()
		w.cancel = nil
	}
}

func (w *wizard) stop() {
	w.seq++
	w.run, w.checking, w.starting = false, false, false
	w.finishOp()
}

func (w *wizard) begin(m *Model) (context.Context, int, tea.Cmd) {
	cleanup := m.dropConn(w.takeConn())
	w.stop()
	w.run = true
	ctx, cancel := context.WithCancel(m.backgroundContext())
	w.cancel = cancel
	return ctx, w.seq, cleanup
}

func (w *wizard) beginSave(m *Model) (context.Context, int) {
	w.finishOp()
	w.seq++
	ctx, cancel := context.WithCancel(m.backgroundContext())
	w.cancel = cancel
	return ctx, w.seq
}

func (w *wizard) beginAgentOp(m *Model) (context.Context, int) {
	w.stop()
	ctx, cancel := context.WithCancel(m.backgroundContext())
	w.cancel = cancel
	return ctx, w.seq
}

// onSetup alone accepts a prepared connection. Every rejected result is
// disposed, even when another wizard has reused the same sequence number.
func (m *Model) onSetup(msg setupMsg) tea.Cmd {
	if w, ok := m.modal.(*wizard); ok && w.owns(msg.owner, msg.seq) && w.step == wzReady && w.run && !w.saved {
		return w.onSetupDone(m, msg)
	}
	return m.dropConn(msg.conn)
}

func (m *Model) resumeWizard() tea.Cmd {
	return m.resumeWizardWith(false)
}

func (m *Model) resumeWizardWith(keepRootExec bool) tea.Cmd {
	w, ok := m.modal.(*wizard)
	if !ok || (!w.run && !w.checking && !w.starting && w.conn == nil) {
		return nil
	}
	if keepRootExec && w.step == wzRootStep && w.run {
		return nil
	}
	checking, act, ended := w.checking, w.checkAct, w.checkEnded
	w.stop()
	w.conn = nil
	for i := range w.checks {
		if w.checks[i].state == ckRunning {
			w.checks[i].state = ckFailed
		}
	}
	if checking && w.saved {
		return w.recheck(m, act, ended)
	}
	hint := "Press Enter to try again."
	if w.saved {
		hint = "Check the host's sessions before trying again."
	}
	w.err = &client.UserError{Msg: "the host operation stopped while attached", Hint: hint, Code: "cancelled", Kind: client.KindCancelled}
	return nil
}
