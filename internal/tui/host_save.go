package tui

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type hostSavedMsg struct {
	owner        *wizard
	seq          int
	host         client.Host
	remove       bool
	removed      engine.RemoveHostResult
	baselineWarn string
	err          error
	completion   *hostSaveCompletion
}

func (m *Model) applyHostSaved(msg hostSavedMsg) tea.Cmd {
	if msg.err != nil {
		if msg.remove && client.IsCleanupError(msg.err) {
			return tea.Batch(m.removeHost(msg.host.Name), m.toastErr(msg.err))
		}
		return m.toastErr(msg.err)
	}
	if msg.remove {
		okText := fmt.Sprintf("Forgot %s. Its sessions and the helper stay on the host.", msg.host.Name)
		if len(msg.removed.RotateSecrets) > 0 {
			hint := fmt.Sprintf("Rotate these secrets, which %s got: %s.", msg.host.Name, strings.Join(msg.removed.RotateSecrets, ", "))
			return tea.Batch(m.removeHost(msg.host.Name), m.toastNext(toastSuccess, okText, hint))
		}
		return tea.Batch(m.removeHost(msg.host.Name), m.toast(toastSuccess, okText))
	}
	return nil
}

func (m *Model) saveWizardHost(w *wizard, wctx context.Context, seq int, host client.Host, baseline client.HostBaseline, hasBaseline bool) tea.Cmd {
	be := m.be
	return m.bgCmdFrom(wctx, func(ctx context.Context) tea.Msg {
		msg := hostSavedMsg{owner: w, seq: seq, host: host}
		if err := ctx.Err(); err != nil {
			msg.err = err
			return msg
		}
		if err := be.SaveHost(ctx, host); err != nil {
			msg.err = err
			return msg
		}
		if hasBaseline {
			if bb, ok := be.(wizardBaselineBackend); ok {
				if err := bb.SaveHostBaseline(host.Name, baseline); err != nil {
					msg.baselineWarn = fmt.Sprintf("could not save home baseline: %v", err)
				}
			}
		}
		return msg
	})
}
