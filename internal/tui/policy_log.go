package tui

import (
	"context"
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// policyLogConn is the optional connection surface for reading a walled
// session's trusted audit log (isolation spec 9.1 and 9.4).
type policyLogConn interface {
	PolicyLog(ctx context.Context, a api.PolicyLogArgs) (api.PolicyLogResult, error)
}

var _ policyLogConn = (*client.Conn)(nil)

type policyLogLoadedMsg struct {
	token   uint64
	conn    Conn
	entries []api.PolicyLogEntry
	err     error
}

// policyLogSheet shows recent entries from one walled session's trusted audit
// log, newest at the bottom, scrollable with ↑↓ / j k / PgUp PgDn.
type policyLogSheet struct {
	token       uint64
	host        string
	sessionID   string
	sessionName string
	conn        Conn

	entries  []api.PolicyLogEntry
	top      int
	loading  bool
	err      error
	staleErr error
}

func (m *Model) openPolicyLogSheet() tea.Cmd {
	h, s := m.selectedPair()
	if h == nil || s == nil {
		return nil
	}
	if !h.online() || h.conn == nil {
		return m.toast(toastInfo, sentence(h.name()+" is offline."))
	}
	if !api.IsWalled(s.Wall) {
		return m.toast(toastInfo, "Only walled sessions have a policy log.")
	}
	name := shown(*s).Name
	if name == "" {
		name = s.ID
	}
	m.policySeq++
	ps := &policyLogSheet{
		token:       m.policySeq,
		host:        h.name(),
		sessionID:   s.ID,
		sessionName: name,
		conn:        h.conn,
		loading:     true,
	}
	m.modal = ps
	return m.fetchPolicyLog(ps)
}

func (m *Model) fetchPolicyLog(ps *policyLogSheet) tea.Cmd {
	pc, ok := unclean(ps.conn).(policyLogConn)
	if !ok {
		ps.loading = false
		ps.err = &client.UserError{
			Msg:  "the helper on " + ps.host + " is too old for policy log",
			Hint: brand.Name + " host upgrade " + ps.host,
			Code: "wall_helper_old",
		}
		return nil
	}
	token, conn, sid := ps.token, ps.conn, ps.sessionID
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		res, err := pc.PolicyLog(cctx, api.PolicyLogArgs{ID: sid, Limit: 500})
		return policyLogLoadedMsg{token: token, conn: conn, entries: res.Entries, err: err}
	})
}

func (m *Model) onPolicyLogLoaded(msg policyLogLoadedMsg) tea.Cmd {
	ps, ok := m.modal.(*policyLogSheet)
	if !ok || ps.token != msg.token {
		return nil
	}
	ps.loading = false
	h := m.hostByName(ps.host)
	if h == nil || !h.online() || h.conn != msg.conn {
		ps.staleErr = errors.New("the connection to " + ps.host + " changed")
		return nil
	}
	if msg.err != nil {
		ps.err = msg.err
		return nil
	}
	ps.err = nil
	ps.staleErr = nil
	ps.entries = msg.entries
	// Start scrolled to the most recent entries at the bottom.
	listH := max(m.height-10, 3)
	ps.top = max(len(ps.entries)-listH, 0)
	return nil
}

func (p *policyLogSheet) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	listH := max(m.height-10, 3)
	maxTop := max(len(p.entries)-listH, 0)
	switch k.String() {
	case "esc", "q":
		m.modal = nil
	case "up", "k":
		p.top = max(p.top-1, 0)
	case "down", "j":
		p.top = min(p.top+1, maxTop)
	case "pgup":
		p.top = max(p.top-listH, 0)
	case "pgdown":
		p.top = min(p.top+listH, maxTop)
	case "ctrl+r":
		if p.loading {
			return nil
		}
		h := m.hostByName(p.host)
		if h == nil || !h.online() || h.conn != p.conn {
			p.staleErr = errors.New("the connection to " + p.host + " changed")
			return nil
		}
		p.loading = true
		return m.fetchPolicyLog(p)
	}
	return nil
}

func (p *policyLogSheet) view(m *Model) string {
	w := m.dialogWidth()
	cw := w - 4
	title := "Policy log · " + p.sessionName
	right := ""
	if !p.loading && p.err == nil {
		right = plural(len(p.entries), "entry", "entries")
	}
	hints := []hint{{"↑↓", "scroll"}, {"ctrl+r", "refresh"}, {"esc", "close"}}
	if p.err != nil && len(p.entries) == 0 {
		hints = []hint{{"esc", "close"}}
	}

	var body []string
	switch {
	case p.loading && len(p.entries) == 0:
		body = []string{sKey.Render(m.spinner()) + " " + sFaint.Render("Loading policy log…")}
	case p.err != nil && len(p.entries) == 0:
		body = errorLines(p.err, cw)
	default:
		body = p.renderBody(m, cw)
	}
	return sheet(w, title, sFaint.Render(right), hints, body, toneNormal)
}

func (p *policyLogSheet) renderBody(m *Model, cw int) []string {
	var head []string
	if p.staleErr != nil {
		msg, _ := errText(p.staleErr)
		head = append(head, sWarning.Render(trunc("Stale view: "+msg, cw)))
	}
	if len(p.entries) == 0 {
		head = append(head, sFaint.Render("No policy log entries yet."))
		return head
	}
	listH := max(m.height-10-len(head), 3)
	if p.top > max(len(p.entries)-listH, 0) {
		p.top = max(len(p.entries)-listH, 0)
	}
	out := append([]string(nil), head...)
	if len(out) > 0 {
		out = append(out, "")
	}
	for i := p.top; i < len(p.entries) && i < p.top+listH; i++ {
		out = append(out, renderPolicyLogRow(p.entries[i], cw))
	}
	return out
}

func renderPolicyLogRow(e api.PolicyLogEntry, cw int) string {
	ts := "--:--:--"
	if e.Time != "" {
		if t, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
			ts = t.Local().Format("15:04:05")
		}
	}
	door := api.CleanText(e.Door, 12)
	if door == "" {
		door = api.AuditEventDoor(e.Event)
	}
	ev := api.CleanText(e.Event, 32)
	detail := api.CleanText(e.Detail, 200)
	evSt := sBold
	if isWarnPolicyEvent(ev) {
		evSt = sWarning
	}
	prefix := ts + "  " + fit(door, 6) + "  "
	rest := max(cw-cells(prefix), 8)
	if detail == "" || rest <= cells(ev)+2 {
		return sFaint.Render(prefix) + evSt.Render(trunc(ev, rest))
	}
	evW := min(max(cells(ev), 14), rest/2)
	detW := max(rest-evW-2, 0)
	return sFaint.Render(prefix) + evSt.Render(fit(ev, evW)) + "  " + sFaint.Render(trunc(detail, detW))
}

func isWarnPolicyEvent(ev string) bool {
	switch ev {
	case "egress_held", "egress_denied", "policy_refuse", "hold_deny", "secret_exposed", "wall_downgraded", "disk_full", "link_silent", "link_error", "port_refused":
		return true
	default:
		return strings.Contains(ev, "denied") || strings.Contains(ev, "refused")
	}
}
