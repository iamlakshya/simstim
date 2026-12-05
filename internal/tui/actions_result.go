package tui

import (
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// onOpDone reports a finished operation, and lists the host's sessions again.
func (m *Model) onOpDone(msg opDoneMsg) tea.Cmd {
	var cmd tea.Cmd
	switch {
	case msg.err != nil:
		cmd = m.toastErr(msg.err)
	case msg.warn != "":
		cmd = m.toastNext(toastWarning, msg.warn, msg.hint)
	case msg.ok != "":
		cmd = m.toast(toastSuccess, msg.ok)
	}
	if msg.err == nil && msg.removeHost {
		cmd = tea.Batch(cmd, m.removeHost(msg.host))
	} else if h := m.hostByName(msg.host); h != nil {
		h.changes++
		if msg.err == nil && msg.drop != "" {
			h.sessions = slices.DeleteFunc(h.sessions, func(s client.Session) bool { return s.ID == msg.drop })
			m.syncSel()
		}
		cmd = tea.Batch(cmd, m.listSessions(h))
	}
	if m.rename != nil && m.rename.busy {
		m.rename = nil
	}
	if len(msg.hookFails) > 0 {
		cmd = tea.Batch(append([]tea.Cmd{cmd}, m.hookWarningCmds(msg.hookFails)...)...)
	}
	return cmd
}

func (m *Model) shouldShowWallNotice(notice, unpinnedHost string) bool {
	if notice == "" {
		return false
	}
	if unpinnedHost == "" {
		return true
	}
	if m.unpinnedNoted[unpinnedHost] {
		return false
	}
	m.unpinnedNoted[unpinnedHost] = true
	return true
}

// onStarted shows how a start went, and a warning about the user's answers
// about setup scripts, when they could not be read.
func (m *Model) onStarted(msg startedMsg) tea.Cmd {
	cmd := m.showStarted(msg)
	var cmds []tea.Cmd
	if m.shouldShowWallNotice(msg.wallNotice, msg.unpinnedHost) {
		cmds = append(cmds, m.toast(toastInfo, msg.wallNotice))
	}
	if msg.passOverNotice != "" {
		cmds = append(cmds, m.toast(toastInfo, msg.passOverNotice))
	}
	if w := msg.warn; w != nil {
		cmds = append(cmds, m.toastSetupWarn(w))
	}
	if w := msg.grantWarn; w != nil {
		cmds = append(cmds, m.toastSetupWarn(w))
	}
	if msg.err == nil && msg.s != nil {
		for _, n := range msg.s.Notes {
			cmds = append(cmds, m.toast(toastInfo, client.CleanLine(n)))
		}
	}
	cmds = append(cmds, m.hookWarningCmds(msg.hookFails)...)
	if cmd != nil {
		cmds = append(cmds, cmd)
	}
	return tea.Batch(cmds...)
}

// showStarted shows how a start went, in the form or the quick-start line
// that waits for it, or opens the host's question about it. After esc,
// nothing waits: the launcher asks nothing, and does not attach to the
// session.
func (m *Model) showStarted(msg startedMsg) tea.Cmd {
	d, p := m.waiting(msg.startReq)
	waited := d != nil || p != nil
	if handled, cmd := m.openStartQuestion(msg, waited); handled {
		return cmd
	}
	if msg.err != nil {
		handled, cmd := m.handleAutoStartError(msg, waited)
		if handled {
			return cmd
		}
		if d != nil {
			d.starting, d.err = false, msg.err
			return cmd
		}
		if p != nil {
			p.starting, p.err = false, msg.err
		}
		return tea.Batch(cmd, m.toastErr(msg.err))
	}
	if d != nil {
		m.lastAgent[msg.host] = d.agent()
		m.modal = nil
	}
	if p != nil {
		m.prompt = nil
	}
	h := m.hostByName(msg.host)
	if h == nil || msg.s == nil {
		return m.cancelPlacement(msg.resID)
	}
	h.sessions = append(h.sessions, *msg.s)
	h.changes++
	if waited {
		if m.screen != scrSessions || m.cur != "" && m.cur != h.name() {
			m.openHost(h)
		}
		m.sel, m.autoSel = sessKey{h.name(), msg.s.ID}, false
		m.syncSel()
		if msg.attach {
			return m.jack(h, msg.s.ID, msg.s.Name)
		}
	}
	return tea.Batch(m.toast(toastSuccess, fmt.Sprintf("Started %s on %s.", msg.s.Name, h.name())), m.listSessions(h))
}

func (m *Model) onShellOpened(msg shellOpenedMsg) tea.Cmd {
	hookCmds := m.hookWarningCmds(msg.hookFails)
	if msg.err != nil {
		return tea.Batch(append(hookCmds, m.toastErr(msg.err))...)
	}
	if msg.s == nil {
		return tea.Batch(hookCmds...)
	}
	// Verify the original accepted host connection is still live and unchanged;
	// never resolve a new host under an old selection (cli-spec 15.2).
	var found *hostConn
	for _, h := range m.hosts {
		if h == msg.h && h.conn == msg.conn && h.name() == msg.hostName {
			found = h
			break
		}
	}
	if found == nil {
		return tea.Batch(append(hookCmds, m.toastErr(&client.UserError{
			Msg:  msg.hostName + " changed while opening the shell",
			Hint: "Select the session again and retry.",
			Code: "host_changed",
		}))...)
	}
	if msg.created {
		found.sessions = append(found.sessions, *msg.s)
		found.changes++
	}
	m.sel, m.autoSel = sessKey{found.name(), msg.s.ID}, false
	m.syncSel()
	return tea.Batch(append(hookCmds, m.jack(found, msg.s.ID, msg.s.Name))...)
}
