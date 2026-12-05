package tui

import (
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type rowKind int

const (
	rowSession rowKind = iota
	rowHeader
	rowNote
)

// sessRow is one row of the sessions list.
type sessRow struct {
	kind          rowKind
	h             *hostConn
	s             client.Session
	ordinal       int  // 1-based session number for rowSession (0 for headers/notes)
	sessIdx       int  // index into h.sessions for rowSession (-1 otherwise)
	indent        bool // true for child sessions drawn under their sandbox's primary session
	hasAdvisory   bool
	policyDrifted bool
}

func (r sessRow) key() sessKey { return sessKey{r.h.name(), r.s.ID} }

// rowsHostStamp snapshots O(1) metadata for one host so rows() can validate
// its cached slice in O(hosts) with zero allocations on navigation or frames.
type rowsHostStamp struct {
	h          *hostConn
	status     connStatus
	changes    int
	ptr        *client.Session
	length     int
	firstID    string
	firstState string
	lastID     string
	lastState  string
}

type rowsCache struct {
	valid         bool
	screen        screen
	cur           string
	hideExited    bool
	settings      uint64
	configInvalid bool
	stamps        []rowsHostStamp
	rows          []sessRow
	sessionCount  int
	hasWall       bool
	byKey         map[sessKey]int
}

// hostSessionCounts caches the counts of needs-input and animating sessions
// for one hostConn, validated in O(1) via hostStampOf so View and frameNeed
// stay O(hosts) with zero allocations.
type hostSessionCounts struct {
	stamp     rowsHostStamp
	needInput int
	anim      int
}

func (m *Model) sessionCounts(h *hostConn) (needInput, anim int) {
	if h == nil {
		return 0, 0
	}
	st := hostStampOf(h)
	if c, ok := m.hostCounts[h]; ok && c.stamp == st {
		return c.needInput, c.anim
	}
	for _, s := range h.sessions {
		switch s.State {
		case api.StateNeedsInput:
			needInput++
			anim++
		case api.StateWorking, api.StateStarting:
			anim++
		}
	}
	if m.hostCounts == nil {
		m.hostCounts = make(map[*hostConn]hostSessionCounts, len(m.hosts))
	}
	m.hostCounts[h] = hostSessionCounts{stamp: st, needInput: needInput, anim: anim}
	return needInput, anim
}

func hostStampOf(h *hostConn) rowsHostStamp {
	st := rowsHostStamp{
		h:       h,
		status:  h.status,
		changes: h.changes,
		length:  len(h.sessions),
	}
	if n := len(h.sessions); n > 0 {
		st.ptr = &h.sessions[0]
		st.firstID = h.sessions[0].ID
		st.firstState = h.sessions[0].State
		st.lastID = h.sessions[n-1].ID
		st.lastState = h.sessions[n-1].State
	}
	return st
}

func (m *Model) rowsCacheValid() bool {
	c := &m.rowCache
	if !c.valid || c.screen != m.screen || c.cur != m.cur || c.hideExited != m.hideExited ||
		c.settings != m.settingsApplied || c.configInvalid != m.configInvalid || len(c.stamps) != len(m.hosts) {
		return false
	}
	for i, h := range m.hosts {
		if c.stamps[i] != hostStampOf(h) {
			return false
		}
	}
	return true
}

func rowHasWall(s client.Session) bool {
	return api.IsWalled(s.Wall) || (s.Wall != nil && s.Wall.DowngradedFrom != "")
}

func (m *Model) makeSessRow(h *hostConn, s client.Session, sessIdx int, indent bool) sessRow {
	return sessRow{
		kind:          rowSession,
		h:             h,
		s:             s,
		sessIdx:       sessIdx,
		indent:        indent,
		hasAdvisory:   len(client.SessionAdvisories(s)) > 0,
		policyDrifted: m.sessionPolicyDrifted(h, s),
	}
}

// sessionPolicyDrifted reports whether a running walled primary session's
// recorded LayersHash differs from the launcher's current good config.toml
// and hosts.toml layers (isolation spec 8.8 step 2, 9.4).
func (m *Model) sessionPolicyDrifted(h *hostConn, s client.Session) bool {
	if h == nil || m.configInvalid {
		return false
	}
	drifted, err := client.SessionPolicyDrifted(m.settings, &h.host, s)
	return err != nil || drifted
}

func (m *Model) sessionsOf(h *hostConn) []client.Session {
	var out []client.Session
	for _, s := range h.sessions {
		if m.hideExited && ended(s) {
			continue
		}
		out = append(out, s)
	}
	sortSessions(out)
	return out
}

func matchSession(q string, row client.Session) bool {
	s := shown(row)
	if _, ok := fuzzy(q, s.Name); ok {
		return true
	}
	lq := strings.ToLower(q)
	return strings.HasPrefix(s.ID, q) || strings.Contains(strings.ToLower(s.Agent), lq) || strings.Contains(strings.ToLower(s.Cwd), lq)
}

// rowsMeta returns the cached ordered sessions list along with its precomputed
// session count and wall-column flag so render paths stay O(visible rows).
func (m *Model) rowsMeta() (rows []sessRow, sessionCount int, hasWall bool) {
	if m.screen != scrSessions {
		return nil, 0, false
	}
	if m.rowsCacheValid() {
		return m.rowCache.rows, m.rowCache.sessionCount, m.rowCache.hasWall
	}
	var out []sessRow
	if h := m.selectedHost(); h != nil {
		out = m.groupSandboxRows(h, m.sessionsOf(h))
	} else {
		for _, h := range m.hosts {
			list := m.sessionsOf(h)
			switch {
			case len(list) > 0:
				out = append(out, sessRow{kind: rowHeader, h: h, sessIdx: -1})
				out = append(out, m.groupSandboxRows(h, list)...)
			case h.status == stFailed:
				out = append(out, sessRow{kind: rowHeader, h: h, sessIdx: -1}, sessRow{kind: rowNote, h: h, sessIdx: -1})
			case h.status == stOffline:
				out = append(out, sessRow{kind: rowHeader, h: h, sessIdx: -1})
			}
		}
	}
	byKey := make(map[sessKey]int, len(out))
	for i := range out {
		if out[i].kind != rowSession {
			continue
		}
		sessionCount++
		out[i].ordinal = sessionCount
		byKey[out[i].key()] = i
		if !hasWall && rowHasWall(out[i].s) {
			hasWall = true
		}
	}
	stamps := m.rowCache.stamps[:0]
	for _, h := range m.hosts {
		stamps = append(stamps, hostStampOf(h))
	}
	m.rowCache = rowsCache{
		valid:         true,
		screen:        m.screen,
		cur:           m.cur,
		hideExited:    m.hideExited,
		settings:      m.settingsApplied,
		configInvalid: m.configInvalid,
		stamps:        stamps,
		rows:          out,
		sessionCount:  sessionCount,
		hasWall:       hasWall,
		byKey:         byKey,
	}
	return out, sessionCount, hasWall
}

// rows lists the sessions screen: one host's sessions, or every host's
// grouped under its name. The ordered list and per-row badges are cached until
// sessions, hosts, view filters, or settings change.
func (m *Model) rows() []sessRow {
	rows, _, _ := m.rowsMeta()
	return rows
}

func (m *Model) rowsWithIndex() ([]sessRow, map[sessKey]int) {
	rows, _, _ := m.rowsMeta()
	if len(rows) == 0 {
		return nil, nil
	}
	return rows, m.rowCache.byKey
}

func (m *Model) cachedSessionRowCount() int {
	_, n, _ := m.rowsMeta()
	return n
}

// groupSandboxRows orders sessions of one host so every child session whose
// primary session is visible sits directly underneath its primary session,
// indented (isolation spec 6.11).
func (m *Model) groupSandboxRows(h *hostConn, list []client.Session) []sessRow {
	idxByID := make(map[string]int, len(h.sessions))
	for i := range h.sessions {
		if _, exists := idxByID[h.sessions[i].ID]; !exists {
			idxByID[h.sessions[i].ID] = i
		}
	}
	present := make(map[string]bool, len(list))
	for _, s := range list {
		present[s.ID] = true
	}
	children := map[string][]client.Session{}
	var roots []client.Session
	for _, s := range list {
		if s.SandboxOf != "" && present[s.SandboxOf] {
			children[s.SandboxOf] = append(children[s.SandboxOf], s)
			continue
		}
		roots = append(roots, s)
	}
	out := make([]sessRow, 0, len(list))
	for _, r := range roots {
		idx, ok := idxByID[r.ID]
		if !ok {
			idx = -1
		}
		out = append(out, m.makeSessRow(h, r, idx, false))
		for _, c := range children[r.ID] {
			cidx, ok := idxByID[c.ID]
			if !ok {
				cidx = -1
			}
			out = append(out, m.makeSessRow(h, c, cidx, true))
		}
	}
	return out
}

func sessionRows(rows []sessRow) int {
	n := 0
	for _, r := range rows {
		if r.kind == rowSession {
			n++
		}
	}
	return n
}

// selected is the selected session, or nil.
func (m *Model) selected() *client.Session {
	h, s := m.selectedPair()
	if h == nil {
		return nil
	}
	return s
}

func (m *Model) selectedPair() (*hostConn, *client.Session) {
	if m.screen != scrSessions || m.sel == (sessKey{}) {
		return nil, nil
	}
	rows, byKey := m.rowsWithIndex()
	if m.selIdx >= 0 && m.selIdx < len(rows) {
		r := rows[m.selIdx]
		if r.kind == rowSession && r.key() == m.sel && r.h != nil &&
			r.sessIdx >= 0 && r.sessIdx < len(r.h.sessions) && r.h.sessions[r.sessIdx].ID == m.sel.id {
			return r.h, &r.h.sessions[r.sessIdx]
		}
	}
	if idx, ok := byKey[m.sel]; ok && idx >= 0 && idx < len(rows) {
		r := rows[idx]
		if r.h != nil && r.sessIdx >= 0 && r.sessIdx < len(r.h.sessions) && r.h.sessions[r.sessIdx].ID == m.sel.id {
			return r.h, &r.h.sessions[r.sessIdx]
		}
	}
	h := m.hostByName(m.sel.host)
	if h == nil {
		return nil, nil
	}
	for i := range h.sessions {
		if h.sessions[i].ID == m.sel.id {
			return h, &h.sessions[i]
		}
	}
	return nil, nil
}

// syncSel keeps the selection on the same session after the list changes,
// or on the nearest one if it went away. A wanted session (the one last
// attached to) is taken as soon as it is listed.
func (m *Model) syncSel() {
	m.hostSel = max(min(m.hostSel, len(m.visibleHosts())-1), 0)
	rows, byKey := m.rowsWithIndex()
	find := func(k sessKey) int {
		if idx, ok := byKey[k]; ok && idx >= 0 && idx < len(rows) {
			return idx
		}
		return -1
	}
	idx := -1
	if m.want != (sessKey{}) {
		if idx = find(m.want); idx >= 0 {
			m.want, m.autoSel = sessKey{}, false
		}
	}
	if idx < 0 {
		idx = find(m.sel)
		switch {
		case m.autoSel:
			idx = nearestSession(rows, 0)
		case idx < 0:
			idx = nearestSession(rows, m.selIdx)
		}
	}
	m.selIdx = max(idx, 0)
	if idx >= 0 {
		m.sel = rows[idx].key()
	} else {
		m.sel = sessKey{}
	}
	m.scrollTo()
}

func nearestSession(rows []sessRow, i int) int {
	if len(rows) == 0 {
		return -1
	}
	i = min(max(i, 0), len(rows)-1)
	for j := i; j < len(rows); j++ {
		if rows[j].kind == rowSession {
			return j
		}
	}
	for j := i; j >= 0; j-- {
		if rows[j].kind == rowSession {
			return j
		}
	}
	return -1
}

// scrollTo keeps the selected row in view.
func (m *Model) scrollTo() {
	listH := m.listRoom()
	if m.screen == scrHosts {
		n := len(m.visibleHosts())
		if m.hostSel < m.hostTop {
			m.hostTop = m.hostSel
		}
		if m.hostSel >= m.hostTop+listH {
			m.hostTop = m.hostSel - listH + 1
		}
		m.hostTop = max(0, min(m.hostTop, n-listH))
		return
	}
	n := len(m.rows())
	if m.selIdx < m.sessTop {
		m.sessTop = m.selIdx
	}
	if m.selIdx >= m.sessTop+listH {
		m.sessTop = m.selIdx - listH + 1
	}
	m.sessTop = max(0, min(m.sessTop, n-listH))
	// A group header just above the first row stays in view.
	if m.sessTop == 1 && m.selIdx == 1 {
		m.sessTop = 0
	}
}

// moveSel moves the session selection by d rows, skipping headers.
func (m *Model) moveSel(d int) {
	rows := m.rows()
	if len(rows) == 0 {
		return
	}
	i := m.selIdx
	for {
		i += d
		if i < 0 || i >= len(rows) {
			return
		}
		if rows[i].kind == rowSession {
			break
		}
	}
	m.selIdx, m.sel, m.autoSel, m.want = i, rows[i].key(), false, sessKey{}
	m.scrollTo()
}

func (m *Model) jumpSel(d int) {
	rows := m.rows()
	target := min(max(m.selIdx+d, 0), len(rows)-1)
	if i := nearestSession(rows, target); i >= 0 {
		m.selIdx, m.sel, m.autoSel = i, rows[i].key(), false
		m.scrollTo()
	}
}

func (m *Model) moveHost(d int) {
	n := len(m.visibleHosts())
	m.hostSel = min(max(m.hostSel+d, 0), max(n-1, 0))
	m.scrollTo()
}

// openHost shows the sessions of h, or of every host for nil.
func (m *Model) openHost(h *hostConn) {
	m.screen, m.cur = scrSessions, ""
	if h != nil {
		m.cur = h.name()
	}
	m.prompt = nil
	m.selIdx, m.sessTop, m.autoSel = 0, 0, true
	m.sel = sessKey{}
	m.syncSel()
}

// backToHosts returns to the hosts list, on the host that was open.
func (m *Model) backToHosts() {
	cur := m.cur
	m.screen, m.sel, m.rename, m.prompt = scrHosts, sessKey{}, nil, nil
	for i, h := range m.visibleHosts() {
		if h.name() == cur {
			m.hostSel = i
		}
	}
	m.syncSel()
}
