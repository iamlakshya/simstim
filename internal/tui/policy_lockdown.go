package tui

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/engine"
)

type policyLockdownConn interface {
	PolicyLockdown(ctx context.Context, enable bool) (api.PolicyLockdownResult, error)
}

type policyLockdownBackend interface {
	ApplyLockdown(ctx context.Context, targets []engine.LockdownTarget) (engine.LockdownResult, error)
}

type lockdownDoneMsg struct {
	updated    int
	unreached  []string
	persistErr error
	err        error
}

// triggerLockdown activates host-wide lockdown from the launcher palette
// (`policy: lockdown`, isolation spec 8.8 step 4 & 9.4).
func (m *Model) triggerLockdown() tea.Cmd {
	targets := make([]engine.LockdownTarget, 0, len(m.hosts))
	for _, h := range m.hosts {
		t := engine.LockdownTarget{Name: h.name()}
		if lc, ok := unclean(h.conn).(policyLockdownConn); ok && h.conn != nil {
			t.Apply = lc.PolicyLockdown
		}
		targets = append(targets, t)
	}
	be, eng := m.be, m.eng
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		var res engine.LockdownResult
		var err error
		if lb, ok := be.(policyLockdownBackend); ok {
			res, err = lb.ApplyLockdown(bgCtx, targets)
		} else {
			res, err = eng.ApplyLockdown(bgCtx, targets, true)
		}
		return lockdownDoneMsg{
			updated:    res.Updated,
			unreached:  res.Unreached,
			persistErr: res.PersistErr,
			err:        err,
		}
	})
}

func (m *Model) onLockdownDone(msg lockdownDoneMsg) tea.Cmd {
	var cmds []tea.Cmd
	for _, h := range m.hosts {
		if h.online() && h.conn != nil {
			cmds = append(cmds, m.listSessions(h))
		}
	}
	if msg.err != nil {
		return tea.Batch(append(cmds, m.toastErr(msg.err))...)
	}
	if msg.persistErr != nil {
		pmsg, _ := errText(msg.persistErr)
		if len(msg.unreached) > 0 {
			cmds = append(cmds, m.toastNext(toastWarning,
				fmt.Sprintf("Lockdown did not reach %s, and retry state was not saved: %s.", strings.Join(msg.unreached, ", "), pmsg),
				fmt.Sprintf("Run %s policy lockdown once the state directory is writable.", brand.Name)))
			return tea.Batch(cmds...)
		}
		cmds = append(cmds, m.toastNext(toastWarning,
			fmt.Sprintf("Lockdown active (%d sandboxes updated), but pending state was not updated: %s.", msg.updated, pmsg),
			fmt.Sprintf("Run %s policy lockdown to refresh pending state.", brand.Name)))
		return tea.Batch(cmds...)
	}
	if len(msg.unreached) > 0 {
		cmds = append(cmds, m.toast(toastWarning, fmt.Sprintf("Lockdown did not reach %s; will apply at next contact.", strings.Join(msg.unreached, ", "))))
		return tea.Batch(cmds...)
	}
	cmds = append(cmds, m.toast(toastSuccess, fmt.Sprintf("Lockdown active (%d sandboxes updated).", msg.updated)))
	return tea.Batch(cmds...)
}
