package tui

import tea "charm.land/bubbletea/v2"

// onSSHHosts keeps the hosts from the SSH config, for the add-host wizard.
func (m *Model) onSSHHosts(msg sshHostsMsg) tea.Cmd {
	m.sshHosts = msg.hosts
	if w, ok := m.modal.(*wizard); ok {
		w.known = msg.hosts
	}
	return nil
}

// needSpin reports whether something on screen moves slowly: a spinner, a
// working glyph or a breathing dot.
func (m *Model) needSpin() bool {
	if b, ok := m.modal.(interface{ busy() bool }); ok && b.busy() {
		return true
	}
	for _, h := range m.hosts {
		if h.status == stConnecting {
			return true
		}
		if _, anim := m.sessionCounts(h); anim > 0 {
			return true
		}
	}
	return false
}

// onToastTick drops expired toasts and waits for the next to expire.
func (m *Model) onToastTick() tea.Cmd {
	if m.toasts.expire(m.now()) {
		if d, ok := m.toasts.next(m.now()); ok {
			return m.after(d, toastTickMsg{})
		}
	}
	return nil
}

// onFolders takes folder completions, for the quick start or the form.
func (m *Model) onFolders(msg foldersMsg) tea.Cmd {
	if p := m.prompt; msg.quick && p != nil && p.host == msg.host && p.asked == msg.prefix {
		p.folders = msg.res.Matches
	}
	if d, ok := m.modal.(*newSession); ok && d.host == msg.host && !msg.quick {
		d.setSuggestions(msg.prefix, msg.res)
	}
	return nil
}

// onAttachEnded comes back from an attach, and tells the wizard if it waited for it.
func (m *Model) onAttachEnded(msg attachDoneMsg) tea.Cmd {
	cmd := m.onAttachDone(msg)
	if w, ok := m.modal.(*wizard); ok && w.waiting != "" && w.waiting == msg.id && w.host.Name == msg.host {
		cmd = tea.Batch(cmd, w.afterAttach(m, msg))
	}
	return cmd
}
