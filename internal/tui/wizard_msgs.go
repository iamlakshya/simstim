package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// onMsg takes the results of the wizard's commands.
func (w *wizard) onMsg(m *Model, msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case probeMsg:
		return w.onProbe(m, msg)
	case installMsg:
		return w.onInstall(m, msg)
	case setupMsg:
		return w.onSetupDone(m, msg)
	case agentChecksMsg:
		return w.onAgentChecks(m, msg)
	case actStartedMsg:
		return w.onActStarted(m, msg)
	case hostSavedMsg:
		return w.onSaved(m, msg)
	case sandboxProbeMsg:
		return w.onSandboxProbe(m, msg)
	case sandboxBootMsg:
		return w.onSandboxBoot(m, msg)
	case sandboxRootDoneMsg:
		return w.onSandboxRootDone(m, msg)
	case sandboxRootSavedMsg:
		return w.onSandboxRootSaved(m, msg)
	case sandboxRootScriptMsg:
		return w.onSandboxRootScript(msg)
	case sandboxSavedMsg:
		return w.onSandboxSaved(m, msg)
	}
	return nil
}

// onProbe shows what the probe found, and goes on to the install or the setup.
func (w *wizard) onProbe(m *Model, msg probeMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzTest || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.checks[0].state = ckFailed
		w.err = w.sshErr(msg.err)
		return nil
	}
	w.plat = msg.p
	w.checks = []check{
		{name: "connect", state: ckOK, took: msg.took},
		{name: "system", state: ckOK, detail: client.CleanLine(msg.p.OS + "/" + msg.p.Arch)},
	}
	if _, ok := m.be.HelperSize(msg.p); !ok && !msg.p.Installed {
		w.checks[1].state = ckFailed
		w.err = &client.UserError{
			Msg:  "this build has no helper for " + client.CleanLine(msg.p.OS+"/"+msg.p.Arch),
			Hint: "Use a Linux host on amd64 or arm64.",
			Code: "no_helper",
		}
		return nil
	}
	if msg.p.Installed {
		w.checks = append(w.checks, check{name: "helper", state: ckOK, detail: m.be.HelperVersion() + " found"})
		if w.made {
			return w.setup(m)
		}
	} else {
		w.checks = append(w.checks, check{name: "helper", state: ckNote, detail: "not installed yet"})
		if w.made {
			// Making the host was the user's yes: the consent screen
			// shows what is installed, and the install runs at once.
			w.step = wzInstall
			return w.install(m)
		}
	}
	return nil
}

// onInstall goes on to the setup once the helper is installed.
func (w *wizard) onInstall(m *Model, msg installMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzInstall || !w.run {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.checks[0].state = ckFailed
		w.err = w.sshErr(msg.err)
		return nil
	}
	w.plat.Installed = true
	if msg.hasBaseline {
		w.baseline = msg.baseline
		w.hasBaseline = true
		w.baselineWarn = ""
	} else if msg.baselineWarn != "" {
		w.baselineWarn = msg.baselineWarn
	}
	return w.setup(m)
}

// onSetupDone shows the setup's steps and saves the host.
func (w *wizard) onSetupDone(m *Model, msg setupMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzReady || !w.run || w.saved {
		if msg.conn != nil {
			return m.dropConn(msg.conn)
		}
		return nil
	}
	if msg.err != nil {
		w.run = false
		w.finishOp()
		w.checks[0].state = ckFailed
		w.err = w.sshErr(msg.err)
		return nil
	}
	if msg.hasBaseline {
		w.baseline = msg.baseline
		w.hasBaseline = true
		w.baselineWarn = ""
	} else if msg.baselineWarn != "" {
		w.baselineWarn = msg.baselineWarn
	}
	w.conn = msg.conn
	info := msg.info
	w.info = &info
	w.checks = []check{{name: "connect", state: ckOK, took: msg.took}}
	if !w.hasBaseline && w.baselineWarn != "" {
		w.checks = append(w.checks, check{
			name:   "home baseline",
			state:  ckFailed,
			detail: client.CleanLine(w.baselineWarn),
		})
	}
	for _, s := range msg.res.Steps {
		c := check{name: s.Name, state: ckOK, detail: s.Detail}
		if !s.OK {
			c.state = ckFailed
			if s.Fix != "" {
				c.detail = strings.TrimSpace(c.detail + "  Try: " + s.Fix)
			}
		}
		w.checks = append(w.checks, c)
	}
	ctx, seq := w.beginSave(m)
	return m.saveWizardHost(w, ctx, seq, w.host, w.baseline, w.hasBaseline)
}

// onSaved adds the saved host to the launcher, then checks its agents.
func (w *wizard) onSaved(m *Model, msg hostSavedMsg) tea.Cmd {
	if !w.owns(msg.owner, msg.seq) || w.step != wzReady || !w.run || w.saved {
		return nil
	}
	w.run = false
	w.finishOp()
	if msg.err != nil {
		w.err = msg.err
		return m.dropConn(w.takeConn())
	}
	if msg.baselineWarn != "" {
		w.baselineWarn = msg.baselineWarn
		w.hasBaseline = false
		w.checks = append(w.checks, check{name: "baseline", state: ckNote, detail: msg.baselineWarn})
	}
	w.saved = true
	saved := w.host.Clone()
	w.savedHost = &saved
	conn := w.takeConn()
	cmd := m.addHost(w.host, conn, w.info)
	if h := m.hostByName(w.host.Name); h != nil {
		m.openHost(h)
	}
	if w.canPrepareSandboxes(conn) {
		return tea.Batch(cmd, w.startSandboxes(m))
	}
	return tea.Batch(cmd, w.loadAgents(m))
}
