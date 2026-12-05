package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// shellOpener is optionally implemented by a Backend to construct the
// interactive SSH shell command off the Bubble Tea Update loop using the
// backend's Store.
type shellOpener interface {
	ShellCmd(ctx context.Context, h client.Host) (*exec.Cmd, error)
}

func (b realBackend) ShellCmd(ctx context.Context, h client.Host) (*exec.Cmd, error) {
	s := &client.SSH{Host: h, Interactive: true, Store: b.eng().Store()}
	return s.Shell(ctx)
}

func (*demoBackend) ShellCmd(context.Context, client.Host) (*exec.Cmd, error) {
	return nil, &client.UserError{
		Msg:  "opening an SSH shell is not available in demo mode",
		Hint: "Run outside --demo against a real host.",
		Code: "shell_unavailable",
	}
}

// shellDoneMsg reports that an SSH shell on a host ended.
type shellDoneMsg struct {
	host string
	err  error
}

// openShell hands the terminal to an interactive SSH shell on the host.
// Building the ssh command (which may run ssh -G and check host pins) runs
// inside funcExec off the Bubble Tea Update loop.
func (m *Model) openShell(h *hostConn) tea.Cmd {
	host := h.host
	name := h.name()
	be, eng := m.be, m.eng
	fallbackCtx := m.rootContext()
	var x *funcExec
	x = &funcExec{runCtx: func(execCtx context.Context, in, out *os.File) error {
		ctx := execCtx
		if ctx == nil || ctx == context.Background() {
			if fallbackCtx != nil {
				ctx = fallbackCtx
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var cmd *exec.Cmd
		var err error
		if opener, ok := be.(shellOpener); ok {
			cmd, err = opener.ShellCmd(ctx, host)
		} else {
			var st *client.Store
			if eng != nil {
				st = eng.Store()
			}
			s := &client.SSH{Host: host, Interactive: true, Store: st}
			cmd, err = s.Shell(ctx)
		}
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, x.stderr(out)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("run the shell: %w", err)
		}
		return nil
	}}
	return m.execWithInput(x, func(err error) tea.Msg { return shellDoneMsg{host: name, err: err} })
}
