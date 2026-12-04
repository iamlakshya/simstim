package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// onConn handles the connection messages.
func (m *Model) onConn(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case dialledMsg:
		return m.onDialled(msg)
	case connDoneMsg:
		return m.onConnDone(msg)
	case redialMsg:
		return m.onRedial(msg)
	case sessionsMsg:
		return m.onSessions(msg)
	case latencyMsg:
		return m.onLatency(msg)
	case doctorMsg:
		return m.onDoctor(msg)
	case factsMsg:
		return m.onFacts(msg)
	case routeMsg:
		if h := m.hostByName(msg.name); h != nil && h.gen == msg.gen {
			h.route = msg.route
		}
		return nil
	case savedImagesMsg:
		m.savedImages = msg.index
		if msg.err == nil {
			m.savedImagesErr = ""
			return nil
		}
		errMsg, hint, explicit := errTextExplicit(msg.err)
		if !explicit {
			hint = fmt.Sprintf("Fix or remove images.lock, or run %s image ls.", brand.Name)
		}
		key := errMsg + "\n" + hint
		if key == m.savedImagesErr {
			return nil
		}
		m.savedImagesErr = key
		return m.toastNext(toastWarning, prefixedSentence("Could not read images.lock", errMsg), hint)
	case refreshTickMsg:
		return m.onRefreshTick()
	case latencyTickMsg:
		return m.onLatencyTick()
	case factsTickMsg:
		return m.onFactsTick()
	}
	return nil
}

// adoptConn installs an already-open connection on h, resetting all per-conn
// request flags and latency samples and starting initial polls and disconnect
// monitoring. Returns false if m.conns already dropped or closed conn.
func (m *Model) adoptConn(h *hostConn, conn Conn, info *client.HostInfo, bumpGen, resolveRoute bool) (tea.Cmd, bool) {
	if conn == nil || !m.conns.adopt(conn) {
		return nil, false
	}
	var cmds []tea.Cmd
	if h.conn != nil && h.conn != conn {
		cmds = append(cmds, m.dropConn(h.conn))
	}
	if bumpGen {
		h.gen++
	}
	h.conn, h.status, h.err, h.backoff, h.facts = conn, stOnline, nil, 0, nil
	h.infoStale, h.doctorErr, h.factsStale, h.factsErr = false, "", false, ""
	h.listing, h.pinging, h.doctoring, h.factsing = false, false, false, false
	h.rtts, h.rtt = nil, rttSpread{}
	if info != nil {
		h.info = info
		h.infoAt = m.now()
	}
	if resolveRoute {
		h.route = ""
		if routeCmd := m.resolveRoute(h); routeCmd != nil {
			cmds = append(cmds, routeCmd)
		}
	}
	cmds = append(cmds, m.listSessions(h), m.ping(h), m.fetchFacts(h), m.waitDone(h.name(), h.gen, h.conn))
	if info == nil {
		cmds = append(cmds, m.doctor(h))
	}
	if m.previewOpen() && m.preview.key.host == h.name() {
		m.cancelPreview()
		cmds = append(cmds, m.peek())
	}
	return tea.Batch(cmds...), true
}

// onDialled takes a finished dial: a live connection, or an error and a retry later.
func (m *Model) onDialled(msg dialledMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen {
		if msg.conn != nil {
			return m.dropConn(msg.conn)
		}
		return nil
	}
	if msg.err != nil {
		h.err = msg.err
		h.status = stFailed
		if offline(msg.err) {
			h.status = stOffline
		}
		h.backoff = nextBackoff(h.backoff)
		return m.after(h.backoff, redialMsg{name: h.name(), gen: h.gen})
	}
	cmd, _ := m.adoptConn(h, msg.conn, nil, false, false)
	return cmd
}

// onConnDone notes a lost connection and dials again later.
func (m *Model) onConnDone(msg connDoneMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen || h.conn == nil {
		return nil
	}
	old := h.conn
	h.conn, h.status, h.rtts, h.rtt, h.facts = nil, stOffline, nil, rttSpread{}, nil
	h.infoStale, h.doctorErr, h.factsStale, h.factsErr = false, "", false, ""
	h.listing, h.pinging, h.doctoring, h.factsing = false, false, false, false
	h.err = &client.UserError{
		Msg:  "lost the connection to " + h.name(),
		Hint: fmt.Sprintf("%s host test %s", brand.Name, client.ShellQuote(h.name())),
		Code: "closed",
	}
	h.backoff = nextBackoff(h.backoff)
	if m.previewOpen() && m.preview.key.host == h.name() {
		m.cancelPreview()
		m.preview.loading = false
		m.preview.err = h.err
	}
	return tea.Batch(m.dropConn(old), m.after(h.backoff, redialMsg{name: h.name(), gen: h.gen}))
}

// onRedial dials a host again, unless it is gone or back online.
func (m *Model) onRedial(msg redialMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen || h.online() {
		return nil
	}
	return m.dial(h)
}

// onSessions takes a host's list of sessions.
func (m *Model) onSessions(msg sessionsMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen {
		return nil
	}
	h.listing = false
	if msg.changes != h.changes {
		return m.listSessions(h) // asked for before a local edit: ask again
	}
	if msg.err != nil {
		if !errors.Is(msg.err, client.ErrClosed) && !errors.Is(msg.err, context.Canceled) {
			h.err = msg.err
		}
		return nil
	}
	h.err = nil
	cmd := m.alertNew(h, msg.list)
	m.noteActivity(h, msg.list)
	h.sessions, h.seenAt = msg.list, m.now()
	m.markHostLoaded(h)
	if h.info != nil {
		h.info.Health = client.EvaluateHostHealth(client.HostHealthInput{
			Host:           h.host,
			Info:           h.info,
			Probe:          h.info.Sandbox,
			Sessions:       h.sessions,
			Now:            m.now(),
			InfoObservedAt: h.infoAt,
		})
	}
	m.syncSel()
	if m.want.host == h.name() {
		m.want = sessKey{} // it is gone: the first live list did not have it
	}
	return cmd
}

// onLatency keeps a ping's round trip. The first one of a connection shows
// at once. After that, the numbers change only with the latency tick.
func (m *Model) onLatency(msg latencyMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen {
		return nil
	}
	h.pinging = false
	if msg.d > 0 {
		h.rtts.add(m.now(), msg.d)
		if h.rtt.n == 0 {
			h.rtt = h.rtts.spread(m.now())
		}
	}
	return nil
}

// onDoctor keeps a host's facts, for the details and the new-session form.
func (m *Model) onDoctor(msg doctorMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen {
		return nil
	}
	h.doctoring = false
	if msg.err != nil {
		if errors.Is(msg.err, context.Canceled) || errors.Is(msg.err, client.ErrClosed) {
			return nil
		}
		h.infoStale = true
		return m.warnHostRefresh(h, &h.doctorErr, "Could not check "+h.name(), msg.err)
	}
	h.infoStale, h.doctorErr = false, ""
	observedAt := msg.observedAt
	if observedAt.IsZero() {
		observedAt = m.now()
	}
	info := msg.info
	info.Health = client.EvaluateHostHealth(client.HostHealthInput{
		Host:           h.host,
		Info:           &info,
		Probe:          info.Sandbox,
		Sessions:       h.sessions,
		Now:            m.now(),
		InfoObservedAt: observedAt,
	})
	h.info = &info
	h.infoAt = observedAt
	if d, ok := m.modal.(*newSession); ok {
		d.refresh(m)
	}
	return nil
}

// onRefreshTick lists every host's sessions again, times a round trip to
// each, and refreshes a peek.
func (m *Model) onRefreshTick() tea.Cmd {
	cmds := make([]tea.Cmd, 0, 4+2*len(m.hosts))
	cmds = append(cmds, m.after(refreshEvery, refreshTickMsg{}), m.loadSavedImages())
	if m.repoOrigin == "" && m.repoOriginErr != nil {
		cmds = append(cmds, m.loadRepoOrigin())
	}
	for _, h := range m.hosts {
		cmds = append(cmds, m.listSessions(h), m.ping(h))
	}
	if s := m.selected(); s != nil && !ended(*s) && m.previewOpen() { // an ended agent's screen stays as it is
		cmds = append(cmds, m.peek())
	}
	return tea.Batch(cmds...)
}

// onLatencyTick shows the newest spread of every host's round trips. A
// host with no round trip in the last minute keeps the last one it showed.
func (m *Model) onLatencyTick() tea.Cmd {
	for _, h := range m.hosts {
		if s := h.rtts.spread(m.now()); s.n > 0 {
			h.rtt = s
		}
	}
	return m.after(latencyEvery, latencyTickMsg{})
}

// onFacts keeps a host's live sandbox facts for the hosts list.
func (m *Model) onFacts(msg factsMsg) tea.Cmd {
	h := m.hostByName(msg.name)
	if h == nil || h.gen != msg.gen {
		return nil
	}
	h.factsing = false
	if msg.err != nil {
		if errors.Is(msg.err, context.Canceled) || errors.Is(msg.err, client.ErrClosed) {
			return nil
		}
		h.factsStale = true
		return m.warnHostRefresh(h, &h.factsErr, "Could not refresh capacity for "+h.name(), msg.err)
	}
	h.factsStale, h.factsErr = false, ""
	f := client.CleanHostFacts(msg.facts)
	h.facts = &f
	return nil
}

func (m *Model) warnHostRefresh(h *hostConn, lastKey *string, prefix string, err error) tea.Cmd {
	errMsg, hint, explicit := errTextExplicit(err)
	if !explicit {
		hint = fmt.Sprintf("%s host doctor %s", brand.Name, client.ShellQuote(h.name()))
	}
	key := errMsg + "\n" + hint
	if key == *lastKey {
		return nil
	}
	*lastKey = key
	return m.toastNext(toastWarning, prefixedSentence(prefix, errMsg), hint)
}

func prefixedSentence(prefix, detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return prefix + "."
	}
	if !strings.HasSuffix(detail, ".") && !strings.HasSuffix(detail, "!") && !strings.HasSuffix(detail, "?") {
		detail += "."
	}
	return prefix + ": " + detail
}

// onFactsTick asks every online host for fresh sandbox facts every 10 s
// (isolation spec 14.10.2).
func (m *Model) onFactsTick() tea.Cmd {
	cmds := make([]tea.Cmd, 0, 1+len(m.hosts))
	cmds = append(cmds, m.after(factsEvery, factsTickMsg{}))
	for _, h := range m.hosts {
		cmds = append(cmds, m.fetchFacts(h))
	}
	return tea.Batch(cmds...)
}
