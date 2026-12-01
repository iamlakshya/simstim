package tui

import (
	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
)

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
		for _, s := range h.sessions {
			if s.State == api.StateWorking || s.State == api.StateStarting || s.State == api.StateNeedsInput {
				return true
			}
		}
	}
	return false
}
