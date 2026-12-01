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
	"github.com/iamlakshya/simstim/internal/engine"
)

// policyConn is the optional connection surface for session policy and held
// network requests. *client.Conn satisfies it; older helpers fail with
// wall_helper_old and invent no list (ux-spec 8, isolation-spec 9.4).
type policyConn interface {
	PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error)
	PolicyRemove(ctx context.Context, id, target string) (api.PolicySnapshot, error)
	PolicyRefuse(ctx context.Context, id, holdID string) (api.PolicySnapshot, error)
	AnswerHold(ctx context.Context, id, holdID, action string) (api.PolicySnapshot, error)
}

var _ policyConn = (*client.Conn)(nil)

type policyConfigWriter interface {
	AddPolicyRule(ctx context.Context, layerKind, layerName, action, target string) error
}

type policyRowKind int

const (
	policyRowHeld policyRowKind = iota + 1
	policyRowRule
)

type policyRow struct {
	kind policyRowKind
	id   string
	held api.HeldRequest
	rule api.PolicyRule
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

	snap     *api.PolicySnapshot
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

func policyConnChangedError(host string) error {
	return &client.UserError{
		Msg:  "the connection to " + host + " changed",
		Hint: "Press Ctrl+R to refresh from the current connection.",
		Code: "connection_changed",
		Kind: client.KindFailed,
	}
}

func policyHostOfflineError(host string, h *hostConn) error {
	if h != nil {
		return offlineErr(h)
	}
	return &client.UserError{
		Msg:  "host " + host + " is no longer available",
		Hint: "Close this sheet with Esc.",
		Code: "host_not_found",
		Kind: client.KindNotFound,
	}
}

func (m *Model) policyConnectionValid(ps *policySheet, conn Conn) bool {
	h := m.hostByName(ps.host)
	return h != nil && h.conn == ps.conn && ps.conn == conn
}

func validatePolicySnapshot(snap api.PolicySnapshot, prev *api.PolicySnapshot) error {
	invalid := func(msg string) error {
		return &client.UserError{
			Msg:  msg,
			Hint: "Press Ctrl+R to refresh, or upgrade the host helper.",
			Code: "policy_snapshot_invalid",
			Kind: client.KindFailed,
		}
	}
	if snap.Version != api.PolicySnapshotVersion {
		return invalid(fmt.Sprintf("unsupported policy snapshot version %d", snap.Version))
	}
	if snap.Revision == 0 {
		return invalid("policy snapshot has zero revision")
	}
	if len(snap.Held) > api.MaxOpenHeldRequests {
		return invalid(fmt.Sprintf("policy snapshot holds %d requests, above the %d cap", len(snap.Held), api.MaxOpenHeldRequests))
	}
	if prev != nil && snap.Revision < prev.Revision {
		return invalid(fmt.Sprintf("policy snapshot revision %d is older than %d", snap.Revision, prev.Revision))
	}
	return nil
}

func cleanPolicySnapshot(snap api.PolicySnapshot) api.PolicySnapshot {
	cp := snap
	cp.Session = api.CleanText(snap.Session, 128)
	cp.Level = api.CleanText(snap.Level, 32)
	cp.Preset = api.CleanText(snap.Preset, 64)
	cp.Unknown = api.CleanText(snap.Unknown, 32)
	cp.Profile = api.CleanText(snap.Profile, 64)
	cp.Repo = api.CleanText(snap.Repo, 255)
	cp.Hold = api.CleanText(snap.Hold, 32)
	cp.AskOpen = api.CleanText(snap.AskOpen, 32)
	cp.Held = make([]api.HeldRequest, len(snap.Held))
	for i, h := range snap.Held {
		h.ID = api.CleanText(h.ID, 64)
		h.Host = api.CleanText(h.Host, 255)
		h.Registrable = api.CleanText(h.Registrable, 255)
		h.UnicodeHost = api.CleanText(h.UnicodeHost, 255)
		cp.Held[i] = h
	}
	cp.Rules = make([]api.PolicyRule, len(snap.Rules))
	for i, r := range snap.Rules {
		r.ID = api.CleanText(r.ID, 64)
		r.Action = api.CleanText(r.Action, 16)
		r.Door = api.CleanText(r.Door, 32)
		r.Target = api.CleanText(r.Target, 255)
		r.Layer = api.CleanText(r.Layer, 64)
		cp.Rules[i] = r
	}
	return cp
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
		if msg.snap.Version != 0 {
			if err := validatePolicySnapshot(msg.snap, ps.snap); err == nil {
				ps.applySnapshot(msg.snap)
			}
		}
		return m.toastErr(msg.err)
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
	cp := cleanPolicySnapshot(snap)
	p.snap = &cp
	p.err = nil
	p.staleErr = nil

	rows := make([]policyRow, 0, len(cp.Held)+len(cp.Rules))
	for _, h := range cp.Held {
		rows = append(rows, policyRow{kind: policyRowHeld, id: h.ID, held: h})
	}
	for _, r := range cp.Rules {
		rows = append(rows, policyRow{kind: policyRowRule, id: r.ID, rule: r})
	}
	p.rows = rows

	// Preserve selection on the same opaque ID across refreshed row order.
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
		return p.handleHeldKey(m, ks, row.held)
	}
	return p.handleRuleKey(m, ks, row.rule)
}

func (p *policySheet) handleHeldKey(m *Model, ks string, h api.HeldRequest) tea.Cmd {
	pc, ok := unclean(p.conn).(policyConn)
	if !ok {
		return nil
	}
	target := formatPolicyHostPort(h.Host, h.Port)
	switch ks {
	case "o":
		return p.runHoldAction(m, pc, h.ID, "once", "", "", fmt.Sprintf("Allowed %s once in %s.", target, p.sessionName))
	case "enter":
		return p.runHoldAction(m, pc, h.ID, "session", "", "", fmt.Sprintf("Granted %s to %s for this session.", target, p.sessionName))
	case "r":
		if p.snap == nil || strings.TrimSpace(p.snap.Repo) == "" {
			return m.toast(toastInfo, "This session has no repository layer.")
		}
		return p.runHoldAction(m, pc, h.ID, "session", "repo", p.snap.Repo, fmt.Sprintf("Granted %s for repository %s.", target, p.snap.Repo))
	case "f":
		if p.snap == nil || strings.TrimSpace(p.snap.Profile) == "" {
			return m.toast(toastInfo, "This session has no profile.")
		}
		return p.runHoldAction(m, pc, h.ID, "session", "profile", p.snap.Profile, fmt.Sprintf("Granted %s for profile %s.", target, p.snap.Profile))
	case "x":
		p.busyOp = true
		token, conn, sid, holdID := p.token, p.conn, p.sessionID, h.ID
		notice := fmt.Sprintf("Refused %s in %s.", target, p.sessionName)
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

func (p *policySheet) runHoldAction(m *Model, pc policyConn, holdID, action, layerKind, layerName, notice string) tea.Cmd {
	p.busyOp = true
	token, conn, sid := p.token, p.conn, p.sessionID
	var target string
	if row, ok := p.selectedRow(); ok && row.kind == policyRowHeld {
		target = formatRuleTargetForLayer(row.held)
	}
	be, eng := m.be, m.eng
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		snap, err := pc.AnswerHold(cctx, sid, holdID, action)
		if err != nil {
			return policyActionMsg{token: token, conn: conn, err: err}
		}
		layerSaved := false
		if layerKind != "" && target != "" {
			if serr := savePolicyLayerRule(cctx, be, eng, layerKind, layerName, "allow", target); serr != nil {
				return policyActionMsg{token: token, conn: conn, snap: snap, err: serr}
			}
			layerSaved = true
		}
		return policyActionMsg{token: token, conn: conn, snap: snap, notice: notice, layerSaved: layerSaved}
	})
}

func (p *policySheet) handleRuleKey(m *Model, ks string, r api.PolicyRule) tea.Cmd {
	if ks != "delete" && ks != "backspace" {
		return nil
	}
	if !r.Removable {
		return m.toast(toastInfo, fmt.Sprintf("Cannot remove rule from %s here.", r.Layer))
	}
	pc, ok := unclean(p.conn).(policyConn)
	if !ok {
		return nil
	}
	p.busyOp = true
	token, conn, sid, ruleID := p.token, p.conn, p.sessionID, r.ID
	notice := fmt.Sprintf("Revoked %s from %s.", r.Target, p.sessionName)
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		snap, err := pc.PolicyRemove(cctx, sid, ruleID)
		return policyActionMsg{token: token, conn: conn, snap: snap, notice: notice, err: err}
	})
}

func savePolicyLayerRule(ctx context.Context, be Backend, eng *engine.Engine, layerKind, layerName, action, target string) error {
	if w, ok := be.(policyConfigWriter); ok {
		return w.AddPolicyRule(ctx, layerKind, layerName, action, target)
	}
	res, err := eng.AddConfigPolicyRule(ctx, engine.AddConfigPolicyRuleRequest{
		LayerKind: layerKind,
		LayerName: layerName,
		Action:    action,
		Door:      api.DefaultPolicyDoor,
		Target:    target,
	})
	if err != nil {
		return err
	}
	return res.PushErr
}
