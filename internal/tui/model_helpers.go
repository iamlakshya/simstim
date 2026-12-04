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
