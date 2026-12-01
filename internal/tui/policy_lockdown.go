package tui

import (
	"context"
	"fmt"
	"strings"
	"sync"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type policyLockdownConn interface {
	PolicyLockdown(ctx context.Context, enable bool) (api.PolicyLockdownResult, error)
}

type lockdownDoneMsg struct {
	updated   int
	unreached []string
	err       error
}

// triggerLockdown activates host-wide lockdown from the launcher palette
// (`policy: lockdown`, isolation spec 8.8 step 4 & 9.4).
func (m *Model) triggerLockdown() tea.Cmd {
	type target struct {
		name string
		conn Conn
	}
	targets := make([]target, 0, len(m.hosts))
	for _, h := range m.hosts {
		targets = append(targets, target{name: h.name(), conn: h.conn})
	}
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		if err := client.DefaultStore().SetLaptopLockdown(bgCtx, true, ""); err != nil {
			return lockdownDoneMsg{err: err}
		}
		type hostRes struct {
			name      string
			updated   int
			unreached bool
		}
		outs := make([]hostRes, len(targets))
		var wg sync.WaitGroup
		for i, t := range targets {
			wg.Add(1)
			go func(idx int, t target) {
				defer wg.Done()
				outs[idx].name = t.name
				lc, ok := unclean(t.conn).(policyLockdownConn)
				if !ok || t.conn == nil {
					outs[idx].unreached = true
					return
				}
				cctx, cancel := context.WithTimeout(bgCtx, client.PolicyPushHostTimeout)
				res, err := lc.PolicyLockdown(cctx, true)
				cancel()
				if err != nil || len(res.Failed) > 0 {
					outs[idx].unreached = true
					return
				}
				_ = client.DefaultStore().ClearPolicyPending(bgCtx, t.name, false, true)
				outs[idx].updated = len(res.Updated)
			}(i, t)
		}
		wg.Wait()
		var updated int
		var unreached []string
		for _, o := range outs {
			if o.unreached {
				unreached = append(unreached, o.name)
				continue
			}
			updated += o.updated
		}
		if len(unreached) > 0 {
			en := true
			_ = client.DefaultStore().MarkPolicyPending(bgCtx, unreached, false, &en)
		}
		return lockdownDoneMsg{updated: updated, unreached: unreached}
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
	if len(msg.unreached) > 0 {
		cmds = append(cmds, m.toast(toastWarning, fmt.Sprintf("Lockdown did not reach %s; will apply at next contact.", strings.Join(msg.unreached, ", "))))
		return tea.Batch(cmds...)
	}
	cmds = append(cmds, m.toast(toastSuccess, fmt.Sprintf("Lockdown active (%d sandboxes updated).", msg.updated)))
	return tea.Batch(cmds...)
}
