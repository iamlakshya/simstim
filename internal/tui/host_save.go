package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

type hostSavedMsg struct {
	owner      *wizard
	seq        int
	host       client.Host
	remove     bool
	err        error
	completion *hostSaveCompletion
}

func (m *Model) applyHostSaved(msg hostSavedMsg) tea.Cmd {
	if msg.err != nil {
		if msg.remove && client.IsCleanupError(msg.err) {
			return tea.Batch(m.removeHost(msg.host.Name), m.toastErr(msg.err))
		}
		return m.toastErr(msg.err)
	}
	if msg.remove {
		return tea.Batch(m.removeHost(msg.host.Name),
			m.toast(toastSuccess, fmt.Sprintf("Forgot %s. Its sessions and the helper stay on the host.", msg.host.Name)))
	}
	return nil
}

func (m *Model) saveWizardHost(w *wizard, wctx context.Context, seq int, host client.Host) tea.Cmd {
	be := m.be
	return m.bgCmdFrom(wctx, func(ctx context.Context) tea.Msg {
		msg := hostSavedMsg{owner: w, seq: seq, host: host}
		if err := ctx.Err(); err != nil {
			msg.err = err
			return msg
		}
		msg.err = be.SaveHost(ctx, host)
		return msg
	})
}
