package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

type policyRowKind int

const (
	policyRowHeld policyRowKind = iota + 1
	policyRowRule
)

type policyRow struct {
	kind    policyRowKind
	id      string          // raw operational ID (never display-truncated)
	held    api.HeldRequest // display-cleaned copy for rendering
	rawHeld api.HeldRequest // raw operational copy for RPCs/config writes
	rule    api.PolicyRule  // display-cleaned copy for rendering
	rawRule api.PolicyRule  // raw operational copy for RPCs
}

type policyLoadedMsg struct {
	token uint64
	conn  Conn
	snap  api.PolicySnapshot
	err   error
}

type policyActionMsg struct {
	token      uint64
	conn       Conn
	snap       api.PolicySnapshot
	notice     string
	layerSaved bool
	err        error
}

// policySheet shows one session's held network requests and effective rules
// (isolation-spec 9.4, ux-spec 8).
type policySheet struct {
	token       uint64
	host        string
	sessionID   string
	sessionName string
	conn        Conn

	snap     *api.PolicySnapshot // display-cleaned snapshot for rendering
	rawSnap  *api.PolicySnapshot // raw snapshot for operational identifiers
	rows     []policyRow
	sel      int
	selKind  policyRowKind
	selID    string
	top      int
	loading  bool
	busyOp   bool
	err      error
	staleErr error
}

func (p *policySheet) busy() bool { return p.loading || p.busyOp }

func (m *Model) openPolicySheet() tea.Cmd {
	h, s := m.selectedPair()
	if h == nil || s == nil {
		return nil
	}
	if !h.online() || h.conn == nil {
		return m.toast(toastInfo, sentence(h.name()+" is offline."))
	}
	name := shown(*s).Name
	if name == "" {
		name = s.ID
	}
	m.policySeq++
	ps := &policySheet{
		token:       m.policySeq,
		host:        h.name(),
		sessionID:   s.ID,
		sessionName: name,
		conn:        h.conn,
		loading:     true,
	}
	m.modal = ps
	return m.fetchPolicySnapshot(ps)
}

func (m *Model) fetchPolicySnapshot(ps *policySheet) tea.Cmd {
	pc, ok := unclean(ps.conn).(policyConn)
	if !ok {
		ps.loading = false
		ps.err = &client.UserError{
			Msg:  "the helper on " + ps.host + " is too old for policy commands",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(ps.host),
			Code: "wall_helper_old",
		}
		return nil
	}
	token, conn, sid := ps.token, ps.conn, ps.sessionID
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		snap, err := pc.PolicyList(cctx, sid)
		return policyLoadedMsg{token: token, conn: conn, snap: snap, err: err}
	})
}

func (m *Model) policyConnectionValid(ps *policySheet, conn Conn) bool {
	h := m.hostByName(ps.host)
	return h != nil && h.conn == ps.conn && ps.conn == conn
}

func (m *Model) onPolicyLoaded(msg policyLoadedMsg) tea.Cmd {
	ps, ok := m.modal.(*policySheet)
	if !ok || ps.token != msg.token {
		return nil
	}
	if !m.policyConnectionValid(ps, msg.conn) {
		ps.loading = false
		ps.busyOp = false
		err := policyConnChangedError(ps.host)
		if ps.snap != nil {
			ps.staleErr = err
		} else {
			ps.err = err
		}
		return nil
	}
	ps.loading = false
	if msg.err != nil {
		if ps.snap != nil {
			ps.staleErr = msg.err
		} else {
			ps.err = msg.err
		}
		return nil
	}
	if err := validatePolicySnapshot(msg.snap, ps.snap); err != nil {
		if ps.snap != nil {
			ps.staleErr = err
		} else {
			ps.err = err
		}
		return nil
	}
	ps.applySnapshot(msg.snap)
	return nil
}

func (m *Model) onPolicyAction(msg policyActionMsg) tea.Cmd {
	ps, ok := m.modal.(*policySheet)
	if !ok || ps.token != msg.token {
		return nil
	}
	if !m.policyConnectionValid(ps, msg.conn) {
		ps.busyOp = false
		if ps.snap != nil {
			ps.staleErr = policyConnChangedError(ps.host)
		}
		return nil
	}
	ps.busyOp = false
	if msg.err != nil {
		var cmds []tea.Cmd
		snapApplied := false
		if msg.snap.Version != 0 {
			if err := validatePolicySnapshot(msg.snap, ps.snap); err == nil {
				ps.applySnapshot(msg.snap)
				snapApplied = true
			}
		}
		cmds = append(cmds, m.toastErr(msg.err))
		if msg.layerSaved {
			cmds = append(cmds, m.reloadSettingsCmd())
		}
		if snapApplied || msg.layerSaved {
			if h := m.hostByName(ps.host); h != nil {
				cmds = append(cmds, m.listSessions(h))
			}
		}
		return tea.Batch(cmds...)
	}
	if err := validatePolicySnapshot(msg.snap, ps.snap); err != nil {
		ps.staleErr = err
		return nil
	}
	ps.applySnapshot(msg.snap)
	var cmds []tea.Cmd
	if msg.notice != "" {
		cmds = append(cmds, m.toast(toastSuccess, msg.notice))
	}
	if msg.layerSaved {
		cmds = append(cmds, m.reloadSettingsCmd())
	}
	if h := m.hostByName(ps.host); h != nil {
		cmds = append(cmds, m.listSessions(h))
	}
	return tea.Batch(cmds...)
}

func (p *policySheet) applySnapshot(snap api.PolicySnapshot) {
	raw := clonePolicySnapshot(snap)
	cp := cleanPolicySnapshot(snap)
	p.rawSnap = &raw
	p.snap = &cp
	p.err = nil
	p.staleErr = nil

	rows := make([]policyRow, 0, len(cp.Held)+len(cp.Rules))
	for i, h := range cp.Held {
		rows = append(rows, policyRow{
			kind:    policyRowHeld,
			id:      raw.Held[i].ID,
			held:    h,
			rawHeld: raw.Held[i],
		})
	}
	for i, r := range cp.Rules {
		rows = append(rows, policyRow{
			kind:    policyRowRule,
			id:      raw.Rules[i].ID,
			rule:    r,
			rawRule: raw.Rules[i],
		})
	}
	p.rows = rows

	// Preserve selection on the same opaque raw ID across refreshed row order.
	if p.selID != "" {
		for i, row := range rows {
			if row.kind == p.selKind && row.id == p.selID {
				p.sel = i
				return
			}
		}
	}
	if len(rows) == 0 {
		p.sel = 0
		p.selKind = 0
		p.selID = ""
		p.top = 0
		return
	}
	if p.sel >= len(rows) {
		p.sel = len(rows) - 1
	}
	if p.sel < 0 {
		p.sel = 0
	}
	p.selKind = rows[p.sel].kind
	p.selID = rows[p.sel].id
}

func (p *policySheet) selectedRow() (policyRow, bool) {
	if p.sel < 0 || p.sel >= len(p.rows) {
		return policyRow{}, false
	}
	return p.rows[p.sel], true
}

func (p *policySheet) move(delta int) {
	if len(p.rows) == 0 {
		return
	}
	p.sel = min(max(p.sel+delta, 0), len(p.rows)-1)
	p.selKind = p.rows[p.sel].kind
	p.selID = p.rows[p.sel].id
}

func (p *policySheet) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	ks := k.String()
	switch ks {
	case "esc", "q":
		m.modal = nil
		return nil
	case "up", "k":
		p.move(-1)
		return nil
	case "down", "j":
		p.move(1)
		return nil
	case "ctrl+r":
		if p.busy() {
			return nil
		}
		h := m.hostByName(p.host)
		if h == nil || !h.online() || h.conn == nil {
			err := policyHostOfflineError(p.host, h)
			if p.snap != nil {
				p.staleErr = err
			} else {
				p.err = err
			}
			return nil
		}
		if h.conn != p.conn {
			m.policySeq++
			p.token = m.policySeq
			p.conn = h.conn
		}
		p.loading = true
		return m.fetchPolicySnapshot(p)
	}
	if p.busy() || p.snap == nil || p.err != nil {
		return nil
	}
	if p.staleErr != nil {
		return m.toast(toastInfo, "Policy view is stale. Press Ctrl+R to refresh.")
	}
	if !m.policyConnectionValid(p, p.conn) {
		p.staleErr = policyConnChangedError(p.host)
		return nil
	}
	row, ok := p.selectedRow()
	if !ok {
		return nil
	}
	if row.kind == policyRowHeld {
		return p.handleHeldKey(m, ks, row)
	}
	return p.handleRuleKey(m, ks, row)
}

func (p *policySheet) handleHeldKey(m *Model, ks string, row policyRow) tea.Cmd {
	pc, ok := unclean(p.conn).(policyConn)
	if !ok {
		return nil
	}
	raw := row.rawHeld
	dispTarget := formatPolicyHostPort(row.held.Host, row.held.Port)
	layerTarget := formatRuleTargetForLayer(raw)
	switch ks {
	case "o":
		return p.runHoldAction(m, pc, raw.ID, "once", "", "", layerTarget, fmt.Sprintf("Allowed %s once in %s.", dispTarget, p.sessionName))
	case "enter":
		return p.runHoldAction(m, pc, raw.ID, "session", "", "", layerTarget, fmt.Sprintf("Granted %s to %s for this session.", dispTarget, p.sessionName))
	case "r":
		if p.rawSnap == nil || strings.TrimSpace(p.rawSnap.Repo) == "" {
			return m.toast(toastInfo, "This session has no repository layer.")
		}
		dispRepo := p.snap.Repo
		return p.runHoldAction(m, pc, raw.ID, "session", "repo", p.rawSnap.Repo, layerTarget, fmt.Sprintf("Granted %s for repository %s.", dispTarget, dispRepo))
	case "f":
		if p.rawSnap == nil || strings.TrimSpace(p.rawSnap.Profile) == "" {
			return m.toast(toastInfo, "This session has no profile.")
		}
		dispProfile := p.snap.Profile
		return p.runHoldAction(m, pc, raw.ID, "session", "profile", p.rawSnap.Profile, layerTarget, fmt.Sprintf("Granted %s for profile %s.", dispTarget, dispProfile))
	case "x":
		p.busyOp = true
		token, conn, sid, holdID := p.token, p.conn, p.sessionID, raw.ID
		notice := fmt.Sprintf("Refused %s in %s.", dispTarget, p.sessionName)
		return m.bgCmd(func(bgCtx context.Context) tea.Msg {
			cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
			defer cancel()
			snap, err := pc.PolicyRefuse(cctx, sid, holdID)
			return policyActionMsg{token: token, conn: conn, snap: snap, notice: notice, err: err}
		})
	case "delete", "backspace":
		// Delete never removes an ordinary rule through a held row (ux-spec 8).
		return nil
	}
	return nil
}

func (p *policySheet) runHoldAction(m *Model, pc policyConn, holdID, action, layerKind, layerName, layerTarget, notice string) tea.Cmd {
	p.busyOp = true
	token, conn, sid := p.token, p.conn, p.sessionID
	var host *client.Host
	if hc := m.hostByName(p.host); hc != nil {
		hCopy := hc.host
		host = &hCopy
	}
	be, eng := m.be, m.eng
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		if layerKind != "" && layerTarget != "" {
			if cerr := checkPolicyLayerRuleAllowed(cctx, be, eng, host, layerKind, layerName, "allow", layerTarget); cerr != nil {
				return policyActionMsg{token: token, conn: conn, err: cerr}
			}
		}
		snap, err := pc.AnswerHold(cctx, sid, holdID, action)
		if err != nil {
			return policyActionMsg{token: token, conn: conn, err: err}
		}
		layerSaved := false
		if layerKind != "" && layerTarget != "" {
			var serr error
			layerSaved, serr = savePolicyLayerRule(cctx, be, eng, layerKind, layerName, "allow", layerTarget)
			if serr != nil {
				return policyActionMsg{token: token, conn: conn, snap: snap, layerSaved: layerSaved, err: serr}
			}
		}
		return policyActionMsg{token: token, conn: conn, snap: snap, notice: notice, layerSaved: layerSaved}
	})
}

func (p *policySheet) handleRuleKey(m *Model, ks string, row policyRow) tea.Cmd {
	if ks != "delete" && ks != "backspace" {
		return nil
	}
	if !row.rawRule.Removable {
		return m.toast(toastInfo, fmt.Sprintf("Cannot remove rule from %s here.", row.rule.Layer))
	}
	pc, ok := unclean(p.conn).(policyConn)
	if !ok {
		return nil
	}
	p.busyOp = true
	token, conn, sid, ruleID := p.token, p.conn, p.sessionID, row.rawRule.ID
	notice := fmt.Sprintf("Revoked %s from %s.", row.rule.Target, p.sessionName)
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		snap, err := pc.PolicyRemove(cctx, sid, ruleID)
		return policyActionMsg{token: token, conn: conn, snap: snap, notice: notice, err: err}
	})
}
