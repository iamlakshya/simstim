package tui

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// connStatus is where a host's background connection stands.
type connStatus int

const (
	stConnecting connStatus = iota
	stOnline
	stOffline // unreachable; retrying with backoff
	stFailed  // reachable, but something needs fixing; retrying slowly
)

// hostConn is one saved host and its background connection. Only Update
// touches it; the work happens in tea.Cmds that report back with messages.
type hostConn struct {
	host       client.Host
	status     connStatus
	conn       Conn
	gen        int // bumped on every dial, so late answers from old connections are dropped
	err        error
	sessions   []client.Session
	loaded     bool
	seenAt     time.Time
	rtts       rttWindow // the round trips of the last minute (rtt.go)
	rtt        rttSpread // their spread, as the launcher shows it
	route      string    // resolved SSH route from `ssh -G` (spec 14.13)
	info       *client.HostInfo
	infoAt     time.Time
	infoStale  bool
	doctorErr  string
	facts      *api.HostFacts
	factsStale bool
	factsErr   string
	backoff    time.Duration
	listing    bool
	pinging    bool
	doctoring  bool
	factsing   bool
	// changes counts local edits to the list (a new, renamed or deleted
	// session). A list asked for before the latest edit is stale.
	changes int
}

func (h *hostConn) name() string { return h.host.Name }

func (h *hostConn) online() bool { return h.status == stOnline && h.conn != nil }

// routeText returns the host's cleaned SSH route label for the launcher's
// details line ("direct", "jump via <alias>", "proxy command" or "tailnet").
func (h *hostConn) routeText() string {
	if h.route != "" {
		return api.CleanText(h.route, 200)
	}
	if h.info != nil && h.info.Route != "" {
		return api.CleanText(h.info.Route, 200)
	}
	return ""
}

// Messages from the connection commands.
type (
	dialledMsg struct {
		name string
		gen  int
		conn Conn
		err  error
	}
	connDoneMsg struct {
		name string
		gen  int
	}
	redialMsg struct {
		name string
		gen  int
	}
	sessionsMsg struct {
		name    string
		gen     int
		changes int
		list    []client.Session
		err     error
	}
	latencyMsg struct {
		name string
		gen  int
		d    time.Duration
	}
	doctorMsg struct {
		name       string
		gen        int
		info       client.HostInfo
		observedAt time.Time
		err        error
	}
	factsMsg struct {
		name  string
		gen   int
		facts api.HostFacts
		err   error
	}
	routeMsg struct {
		name  string
		gen   int
		route string
	}
	refreshTickMsg struct{}
	latencyTickMsg struct{}
	factsTickMsg   struct{}
)

type hostNameIndex struct {
	byName map[string]*hostConn
	length int
	first  *hostConn
	last   *hostConn
}

func (m *Model) hostIndexFresh() bool {
	if m.hostIndex.byName == nil || m.hostIndex.length != len(m.hosts) {
		return false
	}
	if len(m.hosts) > 0 && (m.hosts[0] != m.hostIndex.first || m.hosts[len(m.hosts)-1] != m.hostIndex.last) {
		return false
	}
	return true
}

func (m *Model) syncHostIndex() {
	if m.hostIndex.byName == nil {
		m.hostIndex.byName = make(map[string]*hostConn, len(m.hosts))
	} else {
		clear(m.hostIndex.byName)
	}
	for _, h := range m.hosts {
		if _, exists := m.hostIndex.byName[h.name()]; !exists {
			m.hostIndex.byName[h.name()] = h
		}
	}
	m.hostIndex.length = len(m.hosts)
	if len(m.hosts) > 0 {
		m.hostIndex.first = m.hosts[0]
		m.hostIndex.last = m.hosts[len(m.hosts)-1]
	} else {
		m.hostIndex.first = nil
		m.hostIndex.last = nil
	}
}

func (m *Model) hostByName(name string) *hostConn {
	if !m.hostIndexFresh() {
		m.syncHostIndex()
	}
	return m.hostIndex.byName[name]
}

// dial starts a background connection to h.
func (m *Model) dial(h *hostConn) tea.Cmd {
	h.gen++
	h.status = stConnecting
	h.listing, h.pinging, h.doctoring, h.factsing = false, false, false, false
	h.rtts, h.rtt = nil, rttSpread{} // a new connection starts its own round trips
	gen, host, be, set := h.gen, h.host, m.be, m.conns
	dialCmd := m.bgCmd(func(bgCtx context.Context) tea.Msg {
		dctx, cancel := context.WithTimeout(bgCtx, 30*time.Second)
		defer cancel()
		c, err := dialClean(dctx, be, host)
		if err == nil && c != nil {
			if bgCtx.Err() != nil || !set.addUnadopted(c) {
				c.Close()
				return nil
			}
		}
		return dialledMsg{name: host.Name, gen: gen, conn: c, err: err}
	})
	if routeCmd := m.resolveRoute(h); routeCmd != nil {
		return tea.Batch(dialCmd, routeCmd)
	}
	return dialCmd
}

func (m *Model) resolveRoute(h *hostConn) tea.Cmd {
	rr, ok := m.be.(routeResolver)
	if !ok || h.host.SSH == "" || (h.host.Machine != nil && h.host.Machine.Provider != "lima") {
		return nil
	}
	gen, host := h.gen, h.host
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		rctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		return routeMsg{name: host.Name, gen: gen, route: rr.HostRoute(rctx, host)}
	})
}

func (m *Model) waitDone(name string, gen int, c Conn) tea.Cmd {
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		m.waiters.Add(1)
		defer m.waiters.Add(-1)
		select {
		case <-c.Done():
			return connDoneMsg{name: name, gen: gen}
		case <-bgCtx.Done():
			return nil
		}
	})
}

func (m *Model) dropConn(c Conn) tea.Cmd {
	if c == nil {
		return nil
	}
	set := m.conns
	return func() tea.Msg {
		set.drop(c)
		return nil
	}
}

// listSessions asks h for its sessions.
func (m *Model) listSessions(h *hostConn) tea.Cmd {
	if !h.online() || h.listing {
		return nil
	}
	h.listing = true
	name, gen, changes, c := h.name(), h.gen, h.changes, h.conn
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 15*time.Second)
		defer cancel()
		list, err := c.Sessions(cctx)
		return sessionsMsg{name: name, gen: gen, changes: changes, list: list, err: err}
	})
}

// ping times one round trip to h, unless one is on its way.
func (m *Model) ping(h *hostConn) tea.Cmd {
	if !h.online() || h.pinging {
		return nil
	}
	h.pinging = true
	name, gen, c := h.name(), h.gen, h.conn
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 15*time.Second)
		defer cancel()
		d, err := c.RoundTrip(cctx)
		if err != nil {
			d = 0
		}
		return latencyMsg{name: name, gen: gen, d: d}
	})
}

func (m *Model) doctor(h *hostConn) tea.Cmd {
	if !h.online() || h.doctoring {
		return nil
	}
	h.doctoring = true
	name, gen, c, nowFn := h.name(), h.gen, h.conn, m.now
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 30*time.Second)
		defer cancel()
		info, err := c.Doctor(cctx)
		return doctorMsg{name: name, gen: gen, info: info, observedAt: nowFn(), err: err}
	})
}

// fetchFacts asks an online host for its live sandbox facts, unless a request
// is already in flight or the helper does not advertise the facts feature
// (isolation spec 14.10.2).
func (m *Model) fetchFacts(h *hostConn) tea.Cmd {
	if !h.online() || h.factsing {
		return nil
	}
	if fc, ok := unclean(h.conn).(interface{ HasFeature(string) bool }); ok && !fc.HasFeature(api.FeatureFacts) {
		return nil
	}
	h.factsing = true
	name, gen, c := h.name(), h.gen, h.conn
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		facts, err := c.Facts(cctx)
		return factsMsg{name: name, gen: gen, facts: facts, err: err}
	})
}

// nextBackoff is 1 s, then doubles up to 30 s.
func nextBackoff(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	return min(d*2, maxBackoff)
}

// offline reports whether err means the host could not be reached at all,
// as opposed to reached but not ready.
func offline(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, client.ErrClosed) {
		return true
	}
	var ue *client.UserError
	if errors.As(err, &ue) && ue.Code != "" {
		return ue.Code == "unreachable"
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	msg, _ := errText(err)
	return strings.HasPrefix(msg, "cannot reach") || strings.Contains(msg, "timed out") ||
		strings.Contains(msg, "Connection refused") || strings.Contains(msg, "No route to host")
}

// reconnect drops h's connection, if any, and dials again now.
func (m *Model) reconnect(h *hostConn) tea.Cmd {
	var cmds []tea.Cmd
	if h.conn != nil {
		cmds = append(cmds, m.dropConn(h.conn))
		h.conn = nil
	}
	h.backoff = 0
	return tea.Batch(append(cmds, m.dial(h))...)
}

// addHost puts a new or changed host in the list. If conn is set, it is a
// ready connection to adopt, so the host needs no second dial.
func (m *Model) addHost(host client.Host, conn Conn, info *client.HostInfo) tea.Cmd {
	h := m.hostByName(host.Name)
	var cmds []tea.Cmd
	if h == nil {
		h = &hostConn{host: host}
		m.hosts = append(m.hosts, h)
		sort.SliceStable(m.hosts, func(i, j int) bool { return m.hosts[i].name() < m.hosts[j].name() })
		m.syncHostIndex()
	} else {
		h.host = host
		m.rowCache.valid = false
		if h.conn != nil {
			cmds = append(cmds, m.dropConn(h.conn))
			h.conn = nil
		}
	}
	if conn == nil {
		return tea.Batch(append(cmds, m.dial(h))...)
	}
	h.info = info
	cmd, ok := m.adoptConn(h, conn, info, true, true)
	if !ok {
		return tea.Batch(append(cmds, m.dial(h))...)
	}
	return tea.Batch(append(cmds, cmd)...)
}

func (m *Model) markHostLoaded(h *hostConn) {
	if !h.loaded {
		h.loaded = true
		m.loadedHosts++
	}
}

// removeHost forgets h here. Its sessions keep running on the host.
func (m *Model) removeHost(name string) tea.Cmd {
	for i, h := range m.hosts {
		if h.name() != name {
			continue
		}
		if h.loaded && m.loadedHosts > 0 {
			m.loadedHosts--
		}
		m.hosts = append(m.hosts[:i], m.hosts[i+1:]...)
		m.syncHostIndex()
		h.gen++
		m.pruneHostState(h)
		if m.defaultHost == name {
			m.defaultHost = ""
		}
		if m.cur == name {
			m.screen, m.cur = scrHosts, ""
		}
		m.syncSel()
		if h.conn != nil {
			return m.dropConn(h.conn)
		}
		return nil
	}
	return nil
}

// rememberCreatedHost lists a machine that Create already saved when a stop
// raced its completion. It issues no dial or preparation request after the stop.
func (m *Model) rememberCreatedHost(host client.Host) {
	if m.hostByName(host.Name) != nil {
		return
	}
	m.hosts = append(m.hosts, &hostConn{host: host, status: stOffline})
	sort.SliceStable(m.hosts, func(i, j int) bool { return m.hosts[i].name() < m.hosts[j].name() })
	m.syncHostIndex()
	m.syncSel()
}
