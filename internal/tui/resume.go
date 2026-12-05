package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/render"
)

// The resume of a session whose agent has ended (docs/contributing/ux-spec.md
// 2.4.1). The host starts the agent again in the same session. The launcher
// then attaches, as after a start.

// resumedMsg is how a resume went.
type resumedMsg struct {
	key          sessKey
	res          *client.ResumeResult
	running      *client.Session
	err          error
	progressText string
}

// resumeSelected starts the selected session's agent again, with the cap
// it asked for, and the secrets it started with, fetched again. While a
// resume of the session runs, the key does nothing. The row still says
// that the agent ended until the host has stopped the old holder.
func (m *Model) resumeSelected() tea.Cmd {
	return m.resumeOrWakeSelected(false)
}

// wakeSelected wakes a stopped session on Enter (isolation spec 9.4), showing
// "Waking <name> on <host>…" and then attaching once it is running.
func (m *Model) wakeSelected() tea.Cmd {
	return m.resumeOrWakeSelected(true)
}

func (m *Model) resumeOrWakeSelected(waking bool) tea.Cmd {
	h, s := m.selectedPair()
	if s == nil {
		return nil
	}
	key := sessKey{h.name(), s.ID}
	if m.resuming[key] {
		return nil
	}
	if !h.online() {
		return m.toastErr(offlineErr(h))
	}
	if m.resuming == nil {
		m.resuming = map[sessKey]bool{}
	}
	m.resuming[key] = true
	text := fmt.Sprintf("Resuming %s on %s…", s.Name, h.name())
	if waking {
		text = fmt.Sprintf("Waking %s on %s…", s.Name, h.name())
	} else if client.CapStopped(*s) && s.MemoryMax > 0 {
		// The cap that stopped the agent applies again, unless the command
		// line gives another.
		text = fmt.Sprintf("Resuming %s on %s, with its cap of %s…", s.Name, h.name(), render.FormatBytes(s.MemoryMax))
	}
	c, be, eng, host, sess := h.conn, m.be, m.eng, h.host, *s
	resume := m.bgCmd(func(ctx context.Context) tea.Msg {
		// Secret validation, fetching, mirror refresh, agent_running race
		// handling and resume run off the Bubble Tea Update loop through the
		// shared engine use case.
		out, err := eng.ResumeSessionWithRace(ctx, engine.ResumeSessionRequest{
			Host:         host,
			Session:      sess,
			Conn:         unclean(c),
			Args:         client.ResumeArgs{ID: key.id},
			FetchSecrets: be.SessionSecrets,
		})
		return resumedMsg{key: key, res: out.Result, running: out.Running, err: err, progressText: text}
	})
	return tea.Batch(m.toast(toastInfo, text), resume)
}

// onResumed shows the session's new row, and attaches to it while it is
// still the one selected and nothing else is open. Otherwise a notice says
// that it runs again.
func (m *Model) onResumed(msg resumedMsg) tea.Cmd {
	delete(m.resuming, msg.key)
	if msg.err != nil {
		if msg.progressText != "" {
			m.toasts.dismiss(msg.progressText)
		}
		return m.toastErr(msg.err)
	}
	h := m.hostByName(msg.key.host)
	if h == nil || (msg.res == nil && msg.running == nil) {
		return nil
	}
	var s client.Session
	var fallback string
	alreadyRunning := msg.res == nil && msg.running != nil
	if msg.res != nil {
		s = msg.res.Session
		fallback = msg.res.MemoryFallback
	} else {
		s = *msg.running
	}
	for i := range h.sessions {
		if h.sessions[i].ID == s.ID {
			h.sessions[i] = s
		}
	}
	h.changes++
	m.syncSel()
	// The new holder's output starts again from its first byte, so what the
	// terminal kept of the old one cannot be replayed.
	if m.attach != nil && m.attach.Key == h.name()+"/"+s.ID {
		m.attach.Valid = false
	}
	if m.sel == msg.key && m.modal == nil && m.prompt == nil && m.rename == nil {
		if fallback != "" {
			return tea.Batch(
				m.toast(toastWarning, fmt.Sprintf("Memory could not be restored; %s started fresh: %s", s.Name, client.CleanLine(fallback))),
				m.jack(h, s.ID, s.Name),
			)
		}
		return m.jack(h, s.ID, s.Name)
	}
	if fallback != "" {
		return tea.Batch(
			m.toast(toastWarning, fmt.Sprintf("Memory could not be restored; %s started fresh: %s", s.Name, client.CleanLine(fallback))),
			m.listSessions(h),
		)
	}
	if alreadyRunning {
		return tea.Batch(m.toast(toastInfo, fmt.Sprintf("%s on %s is already running.", s.Name, h.name())), m.listSessions(h))
	}
	return tea.Batch(m.toast(toastSuccess, fmt.Sprintf("Resumed %s on %s.", s.Name, h.name())), m.listSessions(h))
}

type stoppedMsg struct {
	host      string
	id        string
	name      string
	res       *client.StopResult
	hookFails []client.HookFailure
	warnings  []string
	err       error
}

// stopSelected stops the selected session while keeping its workspace and
// state so it can be woken later (isolation spec 9.4). It delegates to
// Engine.StopSession so managed laptop sync cleanup and stop hooks share one
// implementation with the CLI.
func (m *Model) stopSelected() tea.Cmd {
	h, s := m.selectedPair()
	if h == nil || s == nil {
		return nil
	}
	if !h.online() {
		return m.toastErr(offlineErr(h))
	}
	sc, ok := unclean(h.conn).(engine.SessionStopper)
	if !ok {
		return m.toastErr(&client.UserError{
			Msg:  "the helper on " + h.name() + " is too old to stop sessions",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(h.name()),
			Code: "helper_old",
		})
	}
	hostCfg := h.host.Clone()
	target := *s
	hostName, id, name := h.name(), s.ID, s.Name
	if name == "" {
		name = id
	}
	be, eng, settings := m.be, m.eng, m.settings
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		var hookFails []client.HookFailure
		sctx := withTUIHookSink(ctx, be, &hookFails)
		sCopy := settings
		out, err := eng.StopSession(sctx, engine.StopSessionRequest{
			Host:     &hostCfg,
			Conn:     sc,
			Target:   &target,
			Settings: &sCopy,
		})
		var res *client.StopResult
		if err == nil || out.Result.Session.ID != "" || len(out.Result.Sessions) > 0 {
			r := out.Result
			res = &r
		}
		return stoppedMsg{
			host:      hostName,
			id:        id,
			name:      name,
			res:       res,
			hookFails: hookFails,
			warnings:  out.Warnings,
			err:       err,
		}
	})
}

func (m *Model) onStopped(msg stoppedMsg) tea.Cmd {
	cmds := m.hookWarningCmds(msg.hookFails)
	h := m.hostByName(msg.host)
	if h != nil && msg.res != nil {
		updated := msg.res.Sessions
		if len(updated) == 0 && msg.res.Session.ID != "" {
			updated = []client.Session{msg.res.Session}
		}
		for _, us := range updated {
			for i := range h.sessions {
				if h.sessions[i].ID == us.ID {
					h.sessions[i] = us
				}
			}
		}
		h.changes++
		m.syncSel()
	}
	if msg.err != nil {
		if h != nil && msg.res != nil {
			cmds = append(cmds, m.listSessions(h))
		}
		cmds = append(cmds, m.toastErr(msg.err))
		return tea.Batch(cmds...)
	}
	if h == nil {
		return tea.Batch(cmds...)
	}
	name := client.CleanLine(msg.name)
	host := client.CleanLine(msg.host)
	notice := fmt.Sprintf("Stopped %s on %s. Its work stays.", name, host)
	if msg.res != nil && msg.res.AlreadyStopped {
		notice = fmt.Sprintf("%s on %s is already stopped.", name, host)
	}
	for _, w := range msg.warnings {
		if w != "" {
			cmds = append(cmds, m.toast(toastWarning, w))
		}
	}
	cmds = append(cmds, m.toast(toastSuccess, notice), m.listSessions(h))
	return tea.Batch(cmds...)
}
