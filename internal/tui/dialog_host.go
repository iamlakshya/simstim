package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type repoOriginMsg struct {
	origin string
	err    error
}

func (m *Model) loadRepoOrigin() tea.Cmd {
	if m.repoOriginPending || m.repoOrigin != "" {
		return nil
	}
	r, ok := m.be.(repoOriginResolver)
	if !ok {
		return nil
	}
	m.repoOriginPending = true
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		origin, err := r.RepoOrigin(bgCtx)
		if bgCtx.Err() != nil || errors.Is(err, context.Canceled) {
			return nil
		}
		return repoOriginMsg{origin: origin, err: err}
	})
}

func (m *Model) onRepoOrigin(msg repoOriginMsg) tea.Cmd {
	m.repoOriginPending = false
	if m.repoOrigin != "" {
		m.repoOriginErr = nil
		m.repoOriginWarned = ""
		return nil
	}
	if msg.err != nil {
		m.repoOriginErr = msg.err
		text, hint := repoOriginErrorNotice(msg.err)
		key := text + "\n" + hint
		if key == m.repoOriginWarned {
			return nil
		}
		m.repoOriginWarned = key
		return m.toastNext(toastWarning, text, hint)
	}
	m.repoOriginErr = nil
	m.repoOriginWarned = ""
	m.repoOrigin = msg.origin
	return nil
}

func repoOriginErrorNotice(err error) (text, hint string) {
	const fallbackHint = "Check the repository with git status, or choose a host explicitly."
	if errors.Is(err, context.DeadlineExceeded) {
		return "Could not inspect the current repository: timed out.", fallbackHint
	}
	errMsg, h, explicit := errTextExplicit(err)
	if !explicit {
		h = fallbackHint
	}
	if errMsg == "" {
		return "Could not inspect the current repository.", h
	}
	low := strings.ToLower(errMsg)
	if !strings.Contains(low, "repo") && !strings.Contains(low, "git") {
		return "Could not inspect the current repository: " + strings.TrimRight(errMsg, ".") + ".", h
	}
	return sentence(errMsg), h
}

func hasRepoHostRules(s client.Settings) bool {
	for _, r := range s.Repos {
		if r.Sandbox.Host != nil {
			return true
		}
	}
	return false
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
	h       *hostConn
	auto    bool
	meta    engine.CandidateRuleMeta
	err     error
	pending bool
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
	if m.repoOrigin == "" {
		if m.repoOriginErr != nil {
			return resolvedTarget{err: m.repoOriginErr}
		}
		if m.repoOriginPending && hasRepoHostRules(m.settings) {
			return resolvedTarget{pending: true}
		}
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

func (m *Model) repoOriginBlockedToast(t resolvedTarget) tea.Cmd {
	m.backToHosts()
	if t.err != nil {
		text, hint := repoOriginErrorNotice(t.err)
		return tea.Batch(m.toastNext(toastError, text, hint), m.loadRepoOrigin())
	}
	return m.toast(toastInfo, "Inspecting repository to choose a host; choose a host or wait a moment.")
}

func (m *Model) openNewSession() tea.Cmd {
	t := m.resolveNewSessionTarget()
	if t.err != nil || t.pending {
		return m.repoOriginBlockedToast(t)
	}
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
