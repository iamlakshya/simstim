package tui

import (
	"context"
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// op runs one request on h's connection and reports with a toast.
func (m *Model) op(h *hostConn, ok string, fn func(context.Context, Conn) error) tea.Cmd {
	if !h.online() {
		if m.rename != nil {
			m.rename = nil
		}
		return m.toastErr(offlineErr(h))
	}
	name, c := h.name(), h.conn
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return opDoneMsg{host: name, ok: ok, err: fn(cctx, c)}
	})
}

func offlineErr(h *hostConn) error {
	if h.status == stConnecting {
		return &client.UserError{Msg: "still connecting to " + h.name(), Hint: "Wait a moment, then try again.", Code: "connecting"}
	}
	return &client.UserError{Msg: h.name() + " is offline", Hint: fmt.Sprintf("%s host test %s", brand.Name, h.name()), Code: "offline"}
}

// newSessionTarget picks the host (or automatic placement) for "session: new":
// the host in play, the selected session's host on the all-sessions list, or
// the shared local resolver (DefaultHostEnv(), hosts.toml `default`, sole
// non-shared host).
func (m *Model) newSessionTarget() (h *hostConn, auto bool) {
	if h := m.selectedHost(); h != nil {
		return h, false
	}
	if h, _ := m.selectedPair(); h != nil {
		return h, false
	}
	hosts := make([]client.Host, len(m.hosts))
	for i, hc := range m.hosts {
		hosts[i] = hc.host
	}
	res, err := client.ResolveHost(client.ResolveHostOptions{
		Hosts:       hosts,
		HostsLoaded: true,
		Default:     m.defaultHost,
	})
	if err != nil {
		return nil, false
	}
	if res.Auto {
		return nil, len(m.hosts) > 0
	}
	return m.hostByName(res.Host.Name), false
}

func (m *Model) newSessionHost() *hostConn {
	h, _ := m.newSessionTarget()
	return h
}

func (m *Model) openNewSession() tea.Cmd {
	h, auto := m.newSessionTarget()
	if auto {
		m.modal = newSessionDialogAuto(m)
		return nil
	}
	if h == nil {
		m.backToHosts()
		return m.toast(toastInfo, "Choose a host, then press n.")
	}
	m.modal = newSessionDialog(m, h)
	return nil
}

// openSelectedHost is Enter on the hosts list.
func (m *Model) openSelectedHost() tea.Cmd {
	if h := m.selectedHost(); h != nil {
		m.openHost(h)
	}
	return nil
}

// startSession sends "new" to the host h, for the start r, through the shared
// engine.StartSession pipeline in non-blocking ReturnQuestions mode
// (decision 0066).
func (m *Model) startSession(h *hostConn, r startReq) tea.Cmd {
	r.host = h.name()
	// A name that looks like an ID fails before any secret is fetched.
	if err := client.CheckSessionName(r.args.Name); err != nil {
		return func() tea.Msg { return startedMsg{startReq: r, err: err} }
	}
	if !h.online() {
		err := offlineErr(h)
		return func() tea.Msg { return startedMsg{startReq: r, err: err} }
	}
	s, warnCmd := m.refreshSettings()
	c, be, host, eng, term := h.conn, m.be, h.host, m.eng, m.terminalInfo()
	return tea.Batch(warnCmd, m.bgCmd(func(ctx context.Context) tea.Msg {
		var wallNotice, unpinnedHost string
		obs := engine.FuncObserver{
			OnStep: func(st engine.Step) {
				switch st.ID {
				case "session.wall_unpinned":
					wallNotice, unpinnedHost = st.Message, host.Name
				case "session.wall_raised":
					if wallNotice == "" {
						wallNotice = st.Message
					}
				}
			},
		}
		baseArgs := r.args
		sCopy := s
		res, err := eng.StartSession(ctx, engine.StartSessionRequest{
			Host:               host,
			Conn:               tuiConnAdapter{c: c},
			Settings:           &sCopy,
			BaseArgs:           &baseArgs,
			WallResolved:       r.wallResolved,
			SetupAnswers:       r.answers,
			SetupAnswered:      r.answered,
			GrantAnswers:       r.grantAnswers,
			GrantAnswered:      r.grantAnswered,
			SkipPolicyLayers:   true,
			SkipResources:      true,
			SkipRuntimeUpgrade: true,
			SkipRemember:       true,
			ReturnQuestions:    true,
			Terminal:           term,
			ProbeWall: func(pctx context.Context) (string, error) {
				lvl, perr := probeConnWall(pctx, c)
				return lvl.String(), perr
			},
			FetchSecrets:     be.Secrets,
			LoadSetupAnswers: be.SetupAnswers,
			LoadGrantAnswers: be.GrantAnswers,
		}, obs)
		if res != nil {
			r.args = res.ResolvedArgs
			r.answered, r.answers = res.SetupAnswered, res.SetupAnswers
			r.grantAnswered, r.grantAnswers = res.GrantAnswered, res.GrantAnswers
			if res.DowngradePrompt != nil {
				dp := res.DowngradePrompt
				return startedMsg{
					startReq: r,
					downgradePrompt: &downgradeInfo{
						host:   dp.Host,
						floor:  dp.Floor,
						from:   dp.From,
						want:   dp.Want,
						shared: dp.Shared,
					},
				}
			}
			if !r.wallResolved && res.WallPlan.Level != "" {
				r.wallResolved = true
			}
			return startedMsg{
				startReq:     r,
				s:            res.Session,
				err:          err,
				warn:         res.SetupWarning,
				grantWarn:    res.GrantWarning,
				wallNotice:   wallNotice,
				unpinnedHost: unpinnedHost,
			}
		}
		return startedMsg{startReq: r, err: err, wallNotice: wallNotice, unpinnedHost: unpinnedHost}
	}))
}

func newSessionTimeout(wallLevel string) time.Duration {
	return engine.SessionStartTimeout(wallLevel)
}

// onStarted shows how a start went, and a warning about the user's answers
// about setup scripts, when they could not be read.
func (m *Model) onStarted(msg startedMsg) tea.Cmd {
	cmd := m.showStarted(msg)
	var cmds []tea.Cmd
	if msg.wallNotice != "" {
		show := true
		if msg.unpinnedHost != "" {
			if m.unpinnedNoted[msg.unpinnedHost] {
				show = false
			} else {
				m.unpinnedNoted[msg.unpinnedHost] = true
			}
		}
		if show {
			cmds = append(cmds, m.toast(toastInfo, msg.wallNotice))
		}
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
		if handled, cmd := m.handleAutoStartError(msg, waited); handled {
			return cmd
		}
		if d != nil {
			d.starting, d.err = false, msg.err
			return nil
		}
		if p != nil {
			p.starting, p.err = false, msg.err
		}
		return m.toastErr(msg.err)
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
		m.cancelPlacement(msg.resID)
		return nil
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

func (m *Model) attachSelected() tea.Cmd {
	h, s := m.selectedPair()
	if s == nil {
		if sessionRows(m.rows()) == 0 {
			return m.openQuickStart()
		}
		return nil
	}
	if ended(*s) {
		return m.openEnded(h, *s)
	}
	return m.jack(h, s.ID, s.Name)
}

type shellOpenedMsg struct {
	h        *hostConn
	hostName string
	conn     Conn
	s        *client.Session
	created  bool
	err      error
}

// openSandboxShell opens or attaches to a shell inside the selected session's
// sandbox (or a host shell in the same folder for an unwalled session),
// retaining the original accepted host connection (cli-spec 15.2, isolation
// spec 6.11).
func (m *Model) openSandboxShell() tea.Cmd {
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
	settings, warnCmd := m.refreshSettings()
	target := *s
	c, host, hostName, eng, term := h.conn, h.host, h.name(), m.eng, m.terminalInfo()
	return tea.Batch(warnCmd, m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		sCopy := settings
		res, err := eng.OpenShellSession(cctx, engine.OpenShellRequest{
			Host:         host,
			Conn:         tuiConnAdapter{c: c},
			Target:       target,
			Settings:     &sCopy,
			Terminal:     term,
			SkipRemember: true,
		}, nil)
		if err != nil {
			return shellOpenedMsg{h: h, hostName: hostName, conn: c, err: err}
		}
		return shellOpenedMsg{h: h, hostName: hostName, conn: c, s: res.Session, created: res.Created}
	}))
}

func (m *Model) onShellOpened(msg shellOpenedMsg) tea.Cmd {
	if msg.err != nil {
		return m.toastErr(msg.err)
	}
	if msg.s == nil {
		return nil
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
		return m.toastErr(&client.UserError{
			Msg:  msg.hostName + " changed while opening the shell",
			Hint: "Select the session again and retry.",
			Code: "host_changed",
		})
	}
	if msg.created {
		found.sessions = append(found.sessions, *msg.s)
		found.changes++
	}
	m.sel, m.autoSel = sessKey{found.name(), msg.s.ID}, false
	m.syncSel()
	return m.jack(found, msg.s.ID, msg.s.Name)
}

// copyAttach copies the command that attaches to the selected session. It
// names the session by host/ID, never by its name, which can mean another
// session (cli-spec 9.2). An address that a shell would not read back as it
// is, as from a host that sends an odd ID, is not copied.
func (m *Model) copyAttach() tea.Cmd {
	h, s := m.selectedPair()
	if s == nil {
		return nil
	}
	addr := h.name() + "/" + s.ID
	if client.ShellWord(addr) != addr {
		return m.toastErr(&client.UserError{Msg: "the address of this session cannot go in a command", Hint: brand.Name + " ls", Code: "bad_address", Kind: client.KindUsage})
	}
	text := brand.Name + " attach " + addr
	return tea.Batch(tea.SetClipboard(text), m.toast(toastSuccess, "Copied: "+text+"."))
}

func (m *Model) confirmDelete() tea.Cmd {
	h, s := m.selectedPair()
	if s == nil {
		return nil
	}
	m.modal = deleteDialog(h, *s)
	return nil
}

// deleteSession runs after the confirm. s is the session as the question
// showed it: the host deletes it only while its name is still s.Name, so a
// session renamed since stays.
func (m *Model) deleteSession(host string, s client.Session) tea.Cmd {
	h := m.hostByName(host)
	if h == nil {
		return nil
	}
	if !h.online() {
		return m.toastErr(offlineErr(h))
	}
	id, c := s.ID, h.conn
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := c.DeleteNamed(cctx, id, s.Name)
		ok := fmt.Sprintf("Deleted %s on %s.", client.CleanLine(s.Name), client.CleanLine(host))
		note, hint := client.WorktreeNote(host, res)
		if note != "" {
			ok += " " + sentence(note)
		}
		if hint != "" {
			// An error kept the worktree: a warning, with what to try.
			return opDoneMsg{host: host, warn: ok, hint: hint, err: err, drop: id}
		}
		return opDoneMsg{host: host, ok: ok, err: err, drop: id}
	})
}

// saveHosts adds, replaces or removes a single host under its per-host lock
// and the hosts.toml file lock, unless the launcher's context ends first: then
// it writes nothing.
func (m *Model) saveHosts(host client.Host, remove bool) tea.Cmd {
	be := m.be
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		msg := hostSavedMsg{host: host, remove: remove}
		if remove {
			msg.removed, msg.err = be.RemoveHost(ctx, host)
		} else {
			msg.err = be.SaveHost(ctx, host)
		}
		return m.completeHostSave(msg)
	})
}

func (m *Model) onHostSaved(msg hostSavedMsg) tea.Cmd {
	if msg.owner == nil || msg.completion != nil {
		var ok bool
		msg, ok = m.hostSaves.acknowledge(msg)
		if !ok {
			return nil
		}
	}
	if msg.owner != nil {
		if w, ok := m.modal.(*wizard); ok && w.owns(msg.owner, msg.seq) && w.step == wzReady && w.run && !w.saved {
			return w.onSaved(m, msg)
		}
		return nil
	}
	return m.applyHostSaved(msg)
}

// testHost measures the round trip to h.
func (m *Model) testHost(h *hostConn) tea.Cmd {
	if !h.online() {
		return m.toastErr(offlineErr(h))
	}
	name, c := h.name(), h.conn
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		d, err := c.RoundTrip(cctx)
		if err != nil {
			return opDoneMsg{host: name, err: err}
		}
		return opDoneMsg{host: name, ok: fmt.Sprintf("%s answers in %s.", name, fmtLatency(d))}
	})
}
