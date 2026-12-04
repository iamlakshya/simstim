package tui

import (
	"context"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type repoOriginMsg struct{ origin string }

func (m *Model) loadRepoOrigin() tea.Cmd {
	r, ok := m.be.(repoOriginResolver)
	if !ok {
		return nil
	}
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		origin := r.RepoOrigin(bgCtx)
		if bgCtx.Err() != nil || origin == "" {
			return nil
		}
		return repoOriginMsg{origin: origin}
	})
}

func (d *newSession) isAuto() bool { return d.host == client.HostAuto }

func newSessionDialogAuto(m *Model) *newSession {
	d := &newSession{
		host:    client.HostAuto,
		choices: autoAgentChoices(m),
		command: newInput("", "a command, for example aider --model sonnet"),
		folder:  newInput("~", "~"),
		name:    newInput("", "the folder name"),
	}
	d.hostChoices, d.hi = hostChoicesFor(m, client.HostAuto)
	return d
}

func hostChoicesFor(m *Model, initial string) (choices []string, idx int) {
	if len(m.hosts) > 1 || initial == client.HostAuto {
		choices = append(choices, client.HostAuto)
	}
	for _, hc := range m.hosts {
		choices = append(choices, hc.name())
	}
	for i, name := range choices {
		if name == initial {
			return choices, i
		}
	}
	return choices, 0
}

func (d *newSession) hostKey(m *Model, ks string) {
	if len(d.hostChoices) <= 1 {
		return
	}
	switch ks {
	case "left", "h":
		if d.hi > 0 {
			d.hi--
			d.applyHostChoice(m)
		}
	case "right", "l":
		if d.hi < len(d.hostChoices)-1 {
			d.hi++
			d.applyHostChoice(m)
		}
	case "space":
		d.hi = (d.hi + 1) % len(d.hostChoices)
		d.applyHostChoice(m)
	}
}

func (d *newSession) applyHostChoice(m *Model) {
	if d.hi < 0 || d.hi >= len(d.hostChoices) {
		return
	}
	d.host = d.hostChoices[d.hi]
	d.hostReason = ""
	d.hostRuleMeta = engine.CandidateRuleMeta{}
	d.err = nil
	d.suggest, d.hints, d.si = nil, false, 0
	if d.isAuto() {
		d.floor = ""
		d.choices = autoAgentChoices(m)
		d.finding = false
		d.ai = 0
		return
	}
	if h := m.hostByName(d.host); h != nil {
		d.floor = strings.TrimSpace(h.host.WallFloor)
		d.choices = agentChoices(h.info)
		d.finding = h.info == nil
		d.ai = 0
		want := m.lastAgent[h.name()]
		for i, c := range d.choices {
			if c.installed && c.kind == want {
				d.ai = i
			}
		}
	}
}

func (d *newSession) hostRow(w int) string {
	row, _ := renderChipRow(d.hostChoices, d.hi, d.field == 6, w)
	return row
}

func (d *newSession) hostReasonLine(w int) string {
	if d.hostReason == "" {
		return ""
	}
	return strings.Repeat(" ", labelW) + sFaint.Render(trunc(d.host+", "+d.hostReason, w))
}

type resolvedTarget struct {
	h    *hostConn
	auto bool
	meta engine.CandidateRuleMeta
}

type candConnSnap struct {
	conn   Conn
	online bool
	err    error
}

func (m *Model) snapshotCandidateConns(meta engine.CandidateRuleMeta) map[string]candConnSnap {
	if len(meta.Candidates) == 0 {
		return nil
	}
	snaps := make(map[string]candConnSnap, len(meta.Candidates))
	for _, cand := range meta.Candidates {
		hc := m.hostByName(cand.Name)
		if hc == nil {
			snaps[cand.Name] = candConnSnap{err: offlineErr(&hostConn{host: cand})}
			continue
		}
		if hc.online() {
			snaps[cand.Name] = candConnSnap{conn: hc.conn, online: true}
		} else {
			snaps[cand.Name] = candConnSnap{err: offlineErr(hc)}
		}
	}
	return snaps
}

// newSessionTarget picks the host (or automatic placement) for "session: new":
// the host in play, the selected session's host on the all-sessions list, or
// the shared local resolver (host rule from sandbox.host, DefaultHostEnv(),
// hosts.toml `default`, sole non-shared host).
func (m *Model) newSessionTarget() (h *hostConn, auto bool) {
	t := m.resolveNewSessionTarget()
	return t.h, t.auto
}

func (m *Model) resolveNewSessionTarget() resolvedTarget {
	if h := m.selectedHost(); h != nil {
		return resolvedTarget{h: h}
	}
	if h, _ := m.selectedPair(); h != nil {
		return resolvedTarget{h: h}
	}
	hosts := make([]client.Host, len(m.hosts))
	for i, hc := range m.hosts {
		hosts[i] = hc.host
	}
	var rulePtr *client.MatchedHostRule
	if matched, ok, err := client.ResolveHostRule(m.settings, m.repoOrigin, "", nil); err == nil && ok {
		rulePtr = &matched
	}
	res, err := client.ResolveHost(client.ResolveHostOptions{
		Rule:        rulePtr,
		Hosts:       hosts,
		HostsLoaded: true,
		Default:     m.defaultHost,
	})
	if err != nil {
		return resolvedTarget{}
	}
	var meta engine.CandidateRuleMeta
	if res.Source == "rule" {
		meta = engine.CandidateRuleMeta{
			Candidates: append([]client.Host(nil), res.Candidates...),
			Source:     res.Source,
			Reason:     res.Reason,
			RuleLabel:  res.RuleLabel,
		}
	}
	if res.Auto {
		return resolvedTarget{auto: len(m.hosts) > 0, meta: meta}
	}
	return resolvedTarget{h: m.hostByName(res.Host.Name), meta: meta}
}

func (m *Model) newSessionHost() *hostConn {
	h, _ := m.newSessionTarget()
	return h
}

func (m *Model) chooseHostFirstToast() tea.Cmd {
	msg := "Choose a host first."
	if k := m.cmdKey("session: new"); k != "" {
		msg = "Choose a host, then press " + k + "."
	}
	return m.toast(toastInfo, msg)
}

func (m *Model) openNewSession() tea.Cmd {
	t := m.resolveNewSessionTarget()
	if t.auto {
		d := newSessionDialogAuto(m)
		if t.meta.Source == "rule" {
			d.hostReason = t.meta.Reason
		}
		m.modal = d
		return nil
	}
	if t.h == nil {
		m.backToHosts()
		return m.chooseHostFirstToast()
	}
	d := newSessionDialog(m, t.h)
	if t.meta.Source == "rule" {
		d.hostReason = t.meta.Reason
		d.hostRuleMeta = t.meta
	}
	m.modal = d
	return nil
}
