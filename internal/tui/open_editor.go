package tui

import (
	"context"
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

// editorOpener is optionally implemented by a Backend to open a session's
// workspace in VS Code, Cursor or Zed (decision 0067, DX 6).
type editorOpener interface {
	SSHConfigReady() bool
	SetupSSHConfig(ctx context.Context) error
	OpenSessionInEditor(ctx context.Context, host client.Host, s client.Session, editor string) (client.OpenEditorResult, error)
}

type editorPreflightMsg struct {
	op      uint64
	host    client.Host
	session client.Session
	s       client.Settings
	warn    string
	seq     uint64
	sshOK   bool
}

type sessionEditorOpenedMsg struct {
	host    string
	session string
	res     client.OpenEditorResult
	err     error
}

func (m *Model) openInEditor() tea.Cmd {
	h, s := m.selectedPair()
	if h == nil || s == nil {
		return nil
	}
	if ended(*s) {
		return m.toast(toastInfo, "The selected session has ended.")
	}
	if !h.online() {
		return m.toastErr(offlineErr(h))
	}
	opener, ok := m.be.(editorOpener)
	if !ok {
		return m.toastErr(&client.UserError{
			Msg:  "opening an editor is not available here",
			Hint: fmt.Sprintf("%s open %s", brand.Name, client.CommandTarget(h.name(), s.ID)),
			Code: "editor_unavailable",
		})
	}
	m.editorOp++
	op := m.editorOp
	be, host, sess, seq := m.be, h.host, *s, m.nextSettingsSeq()
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		if ctx.Err() != nil {
			return nil
		}
		settings, warn := readBackendSettings(be)
		return editorPreflightMsg{
			op:      op,
			host:    host,
			session: sess,
			s:       settings,
			warn:    warn,
			seq:     seq,
			sshOK:   opener.SSHConfigReady(),
		}
	})
}

func (m *Model) onEditorPreflight(msg editorPreflightMsg) tea.Cmd {
	warnCmd := m.applySettings(msg.s, msg.warn, msg.seq)
	if msg.op != m.editorOp || m.modal != nil {
		return warnCmd
	}
	opener, ok := m.be.(editorOpener)
	if !ok {
		return warnCmd
	}
	editor := m.settings.Sessions.Editor
	if !msg.sshOK {
		m.modal = openSSHConfigDialog(msg.host, msg.session, editor)
		return warnCmd
	}
	return tea.Batch(warnCmd, m.launchSessionEditor(opener, msg.host, msg.session, editor, false))
}

func openSSHConfigDialog(host client.Host, s client.Session, editor string) *confirm {
	return &confirm{
		title: "Set up SSH for editors?",
		lines: []string{
			fmt.Sprintf("Opening %s on %s in an editor needs SSH configuration for *.%s.", sessionDisplayName(s), client.CleanLine(host.Name), brand.Name),
			fmt.Sprintf("This writes ~/.ssh/%s/config and adds %q to ~/.ssh/config.", brand.Name, sshconfig.IncludeLine()),
		},
		yes: hint{"enter", "set up and open"},
		no:  hint{"esc", "cancel"},
		run: func(m *Model) tea.Cmd {
			opener, ok := m.be.(editorOpener)
			if !ok {
				return nil
			}
			return m.launchSessionEditor(opener, host, s, editor, true)
		},
	}
}

func (m *Model) launchSessionEditor(opener editorOpener, host client.Host, s client.Session, editor string, setupSSH bool) tea.Cmd {
	name := sessionDisplayName(s)
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if setupSSH {
			if err := opener.SetupSSHConfig(cctx); err != nil {
				return sessionEditorOpenedMsg{host: host.Name, session: name, err: err}
			}
		}
		res, err := opener.OpenSessionInEditor(cctx, host, s, editor)
		return sessionEditorOpenedMsg{host: host.Name, session: name, res: res, err: err}
	})
}

func (m *Model) onSessionEditorOpened(msg sessionEditorOpenedMsg) tea.Cmd {
	if msg.err != nil {
		return m.toastErr(msg.err)
	}
	var cmds []tea.Cmd
	if msg.res.Notice != "" {
		cmds = append(cmds, m.toast(toastWarning, "Remote editor extensions can run commands on this laptop; use restricted mode for untrusted repositories."))
	}
	cmds = append(cmds, m.toast(toastSuccess, fmt.Sprintf("Opened %s on %s in %s.", client.CleanLine(msg.session), client.CleanLine(msg.host), msg.res.Editor)))
	return tea.Batch(cmds...)
}

func sessionDisplayName(s client.Session) string {
	if name := client.CleanLine(s.Name); name != "" {
		return name
	}
	return s.ID
}

func (b realBackend) SSHConfigReady() bool {
	home := b.eng().Store().HomeDir()
	return home != "" && sshconfig.IsConfigured(home)
}

func (b realBackend) SetupSSHConfig(ctx context.Context) error {
	st := b.eng().Store()
	home := st.HomeDir()
	if home == "" {
		return &client.UserError{
			Msg:  "could not find your home folder",
			Hint: "Set HOME and run " + brand.Name + " ssh-config.",
			Code: "no_home",
		}
	}
	_, err := client.SetupSSHConfig(client.WithStore(ctx, st), home, nil)
	return err
}

func (b realBackend) OpenSessionInEditor(ctx context.Context, host client.Host, s client.Session, editor string) (client.OpenEditorResult, error) {
	return client.OpenSessionInEditor(client.WithStore(ctx, b.eng().Store()), host, s, client.OpenEditorOptions{
		ConfigEditor: editor,
	})
}

func (*demoBackend) SSHConfigReady() bool                 { return true }
func (*demoBackend) SetupSSHConfig(context.Context) error { return nil }
func (*demoBackend) OpenSessionInEditor(_ context.Context, host client.Host, s client.Session, editor string) (client.OpenEditorResult, error) {
	if editor == "" {
		editor = client.EditorCode
	}
	return client.OpenEditorResult{
		Editor:    editor,
		SSHHost:   s.ID + "." + host.Name + "." + brand.Name,
		Workspace: client.EditorWorkspace(s),
	}, nil
}
