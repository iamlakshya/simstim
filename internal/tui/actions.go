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
	return &client.UserError{Msg: h.name() + " is offline", Hint: fmt.Sprintf("%s host test %s", brand.Name, client.ShellQuote(h.name())), Code: "offline"}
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
		var hookFails []client.HookFailure
		sctx := withTUIHookSink(ctx, be, &hookFails)
		startReq := engine.StartSessionRequest{
			Host:               host,
			Conn:               tuiConnAdapter{c: c},
			Settings:           &sCopy,
			BaseArgs:           &baseArgs,
			Agent:              r.args.Agent,
			AgentExplicit:      r.args.Agent != "",
			AgentArgs:          r.args.AgentArgs,
			Continue:           r.args.Continue,
			Argv:               r.args.Argv,
			Dir:                r.args.Cwd,
			DirExplicit:        r.args.Cwd != "",
			MakeFolder:         r.args.MakeFolder,
			Name:               r.args.Name,
			Worktree:           r.args.Worktree,
			Base:               r.args.Base,
			Inline:             r.args.Inline,
			Wall:               r.args.Wall,
			Downgrade:          r.args.Downgrade,
			WallResolved:       r.wallResolved,
			Setup:              r.args.Setup,
			Need:               r.args.Need,
			PlacedBy:           r.args.PlacedBy,
			PlaceReason:        r.args.PlaceReason,
			PreFetchedSecrets:  r.args.Secrets,
			SecretBinds:        r.args.SecretBinds,
			SSHKeys:            r.args.SSHKeys,
			SetupAnswers:       r.answers,
			SetupAnswered:      r.answered,
			GrantAnswers:       r.grantAnswers,
			GrantAnswered:      r.grantAnswered,
			SkipRuntimeUpgrade: true,
			SkipRemember:       true,
			ReturnQuestions:    true,
			Terminal:           term,
			ProbeWall: func(pctx context.Context) (string, error) {
				lvl, perr := probeConnWall(pctx, c)
				return lvl.String(), perr
			},
			LoadSetupAnswers: be.SetupAnswers,
			LoadGrantAnswers: be.GrantAnswers,
		}
		if _, isReal := be.(realBackend); isReal {
			if raw, rerr := eng.Store().LoadSettingsRawStrict(); rerr == nil {
				startReq.RawSettings = &raw
			}
		} else {
			startReq.FetchSecrets = be.Secrets
		}
		res, err := eng.StartSession(sctx, startReq, obs)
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
				hookFails:    hookFails,
			}
		}
		return startedMsg{startReq: r, err: err, wallNotice: wallNotice, unpinnedHost: unpinnedHost, hookFails: hookFails}
	}))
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
	h         *hostConn
	hostName  string
	conn      Conn
	s         *client.Session
	created   bool
	err       error
	hookFails []client.HookFailure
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
	c, be, host, hostName, eng, term := h.conn, m.be, h.host, h.name(), m.eng, m.terminalInfo()
	return tea.Batch(warnCmd, m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		sCopy := settings
		var hookFails []client.HookFailure
		sctx := withTUIHookSink(cctx, be, &hookFails)
		res, err := eng.OpenShellSession(sctx, engine.OpenShellRequest{
			Host:         host,
			Conn:         tuiConnAdapter{c: c},
			Target:       target,
			Settings:     &sCopy,
			Terminal:     term,
			SkipRemember: true,
		}, nil)
		if err != nil {
			return shellOpenedMsg{h: h, hostName: hostName, conn: c, err: err, hookFails: hookFails}
		}
		return shellOpenedMsg{h: h, hostName: hostName, conn: c, s: res.Session, created: res.Created, hookFails: hookFails}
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
	cmds := append(m.hookWarningCmds(msg.hookFails), m.jack(found, msg.s.ID, msg.s.Name))
	return tea.Batch(cmds...)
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
	id, c, be, eng, hostCfg, settings := s.ID, h.conn, m.be, m.eng, h.host, m.settings
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		var hookFails []client.HookFailure
		sctx := withTUIHookSink(cctx, be, &hookFails)
		sCopy := settings
		delRes, err := eng.DeleteSession(sctx, engine.DeleteSessionRequest{
			Host:     hostCfg,
			Conn:     tuiConnAdapter{c: c},
			Session:  s,
			Settings: &sCopy,
		})
		res := delRes.Result
		ok := fmt.Sprintf("Deleted %s on %s.", client.CleanLine(s.Name), client.CleanLine(host))
		if delRes.MachineDestroyed && hostCfg.Machine != nil {
			ok += fmt.Sprintf(" Destroyed %s machine %s and forgot %s.", client.CleanLine(hostCfg.Machine.Provider), client.CleanLine(hostCfg.Machine.ID), client.CleanLine(host))
		}
		note, hint := client.WorktreeNote(host, res)
		if note != "" {
			ok += " " + sentence(note)
		}
		if hint != "" {
			// An error kept the worktree: a warning, with what to try.
			return opDoneMsg{host: host, warn: ok, hint: hint, err: err, drop: id, removeHost: delRes.MachineDestroyed, hookFails: hookFails}
		}
		return opDoneMsg{host: host, ok: ok, err: err, drop: id, removeHost: delRes.MachineDestroyed, hookFails: hookFails}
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
