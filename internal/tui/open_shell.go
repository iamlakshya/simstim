package tui

import (
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// shellDoneMsg reports that an SSH shell on a host ended.
type shellDoneMsg struct {
	host string
	err  error
}

// openShell hands the terminal to an interactive SSH shell on the host.
func (m *Model) openShell(h *hostConn) tea.Cmd {
	s := &client.SSH{Host: h.host, Interactive: true}
	cmd, err := s.Shell(m.rootContext())
	if err != nil {
		return m.toastErr(err)
	}
	name := h.name()
	var x *funcExec
	x = &funcExec{run: func(in, out *os.File) error {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, x.stderr(out)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("run the shell: %w", err)
		}
		return nil
	}}
	return m.execWithInput(x, func(err error) tea.Msg { return shellDoneMsg{host: name, err: err} })
}
