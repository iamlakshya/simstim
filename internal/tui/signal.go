package tui

import (
	"context"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// Signals (docs/contributing/ux-spec.md 2.3). Every session row ends in a trace: a small
// braille line of the session's output over the last half minute, scrolling
// as time passes. A busy agent draws a wave, a quiet one a flat line. The
// launcher learns it from each list: the time of the session's last output,
// and whether it is working.

const (
	traceCells      = 8
	traceWindow     = 32 * time.Second
	traceKeep       = 40 * time.Second
	traceBucket     = 500 * time.Millisecond
	traceSpread     = 1.7 // seconds either side of an event
	maxTraceSamples = int(traceKeep/traceBucket) + 2
)

// traceIndex tracks the latest trace event per host and overall so animation
// scheduling stays O(1) without scanning every session's trace history.
type traceIndex struct {
	byHost map[string]time.Time
	latest time.Time
}

func (ti *traceIndex) setHost(host string, at time.Time) {
	if at.IsZero() {
		ti.remove(host)
		return
	}
	if ti.byHost == nil {
		ti.byHost = make(map[string]time.Time)
	}
	ti.byHost[host] = at
	ti.recomputeLatest()
}

func (ti *traceIndex) remove(host string) {
	if ti.byHost == nil {
		return
	}
	delete(ti.byHost, host)
	ti.recomputeLatest()
}

func (ti *traceIndex) recomputeLatest() {
	ti.latest = time.Time{}
	for _, at := range ti.byHost {
		if at.After(ti.latest) {
			ti.latest = at
		}
	}
}

func (m *Model) sessionActivity(host, id string) activity {
	if byHost := m.activity[host]; byHost != nil {
		return byHost[id]
	}
	return activity{}
}

func (m *Model) setSessionActivity(host, id string, a activity) {
	if m.activity == nil {
		m.activity = map[string]map[string]activity{}
	}
	byHost := m.activity[host]
	if byHost == nil {
		byHost = map[string]activity{}
		m.activity[host] = byHost
	}
	byHost[id] = a
}

func (m *Model) setSessionTrace(host, id string, ev []time.Time) {
	if len(ev) == 0 {
		if byHost := m.traces[host]; byHost != nil {
			delete(byHost, id)
			if len(byHost) == 0 {
				delete(m.traces, host)
			}
		}
		return
	}
	if m.traces == nil {
		m.traces = map[string]map[string][]time.Time{}
	}
	byHost := m.traces[host]
	if byHost == nil {
		byHost = map[string][]time.Time{}
		m.traces[host] = byHost
	}
	byHost[id] = ev
}

func trimTraceSamples(ev []time.Time, now time.Time) []time.Time {
	drop := 0
	for drop < len(ev) && now.Sub(ev[drop]) > traceKeep {
		drop++
	}
	if excess := len(ev) - drop - maxTraceSamples; excess > 0 {
		drop += excess
	}
	if drop > 0 {
		copy(ev, ev[drop:])
		ev = ev[:len(ev)-drop]
	}
	return ev
}

// seedTraces installs initial per-session traces (used in demo mode) and
// precomputes per-host aggregate traces and trace index timestamps so View()
// never sorts or mutates maps.
func (m *Model) seedTraces(traces map[sessKey][]time.Time) {
	m.traces = map[string]map[string][]time.Time{}
	if m.hostTraces == nil {
		m.hostTraces = map[string][]time.Time{}
	} else {
		clear(m.hostTraces)
	}
	m.traceIdx = traceIndex{}
	for k, ev := range traces {
		if len(ev) > maxTraceSamples {
			ev = append([]time.Time(nil), ev[len(ev)-maxTraceSamples:]...)
		}
		m.setSessionTrace(k.host, k.id, ev)
	}
	for host := range m.traces {
		m.rebuildHostTrace(host)
	}
}

// rebuildHostTrace merges all current session traces for host into a bounded,
// bucketed timeline in m.hostTraces[host] and refreshes traceIdx with the exact
// latest timestamp so View() stays O(1) per host regardless of session count.
func (m *Model) rebuildHostTrace(host string) {
	hostMap := m.traces[host]
	var latest time.Time
	for _, ev := range hostMap {
		if len(ev) == 0 {
			continue
		}
		if last := ev[len(ev)-1]; last.After(latest) {
			latest = last
		}
	}
	if latest.IsZero() {
		delete(m.hostTraces, host)
		m.traceIdx.remove(host)
		return
	}
	cutoff := latest.Add(-traceKeep)
	seen := make(map[int64]struct{}, maxTraceSamples)
	buckets := make([]time.Time, 0, maxTraceSamples)
	for _, ev := range hostMap {
		for _, e := range ev {
			if e.Before(cutoff) {
				continue
			}
			b := e.Truncate(traceBucket)
			ns := b.UnixNano()
			if _, ok := seen[ns]; ok {
				continue
			}
			seen[ns] = struct{}{}
			buckets = append(buckets, b)
		}
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Before(buckets[j]) })
	if m.hostTraces == nil {
		m.hostTraces = map[string][]time.Time{}
	}
	m.hostTraces[host] = buckets
	m.traceIdx.setHost(host, latest)
}

// pruneHostState deletes all trace, activity and cached session-count entries
// belonging to h in O(1) per host map.
func (m *Model) pruneHostState(h *hostConn) {
	if h == nil {
		return
	}
	host := h.name()
	delete(m.traces, host)
	delete(m.activity, host)
	delete(m.hostCounts, h)
	delete(m.hostTraces, host)
	m.traceIdx.remove(host)
}

// noteActivity records, for every listed session, a moment of output, prunes
// entries for sessions that have disappeared, and updates the host's aggregate
// trace.
func (m *Model) noteActivity(h *hostConn, list []client.Session) {
	now := m.now()
	hostName := h.name()
	present := make(map[string]struct{}, len(list))
	hostTraces := m.traces[hostName]
	for _, s := range list {
		present[s.ID] = struct{}{}
		var ev []time.Time
		if hostTraces != nil {
			ev = hostTraces[s.ID]
		}
		last := time.Time{}
		if len(ev) > 0 {
			last = ev[len(ev)-1]
		}
		switch {
		case !s.LastActivityAt.IsZero():
			at := s.LastActivityAt
			if at.After(now) {
				at = now
			}
			if at.After(last) && now.Sub(at) < traceKeep {
				ev = append(ev, at)
			}
		case s.State == api.StateWorking && now.Sub(last) > time.Second:
			ev = append(ev, now) // no output times from this host: working is enough
		}
		ev = trimTraceSamples(ev, now)
		if len(ev) == 0 {
			if hostTraces != nil {
				delete(hostTraces, s.ID)
			}
			continue
		}
		if hostTraces == nil {
			if m.traces == nil {
				m.traces = map[string]map[string][]time.Time{}
			}
			hostTraces = make(map[string][]time.Time, len(list))
			m.traces[hostName] = hostTraces
		}
		hostTraces[s.ID] = ev
	}
	for id := range hostTraces {
		if _, ok := present[id]; !ok {
			delete(hostTraces, id)
		}
	}
	if len(hostTraces) == 0 {
		delete(m.traces, hostName)
	}
	if hostAct := m.activity[hostName]; hostAct != nil {
		for id := range hostAct {
			if _, ok := present[id]; !ok {
				delete(hostAct, id)
			}
		}
		if len(hostAct) == 0 {
			delete(m.activity, hostName)
		}
	}
	m.rebuildHostTrace(hostName)
}

// trace draws a session's signal, traceCells wide.
func (m *Model) trace(k sessKey, st lipgloss.Style) string {
	return m.traceEvents(m.traces[k.host][k.id], st)
}

func (m *Model) traceEvents(ev []time.Time, st lipgloss.Style) string {
	now := m.now()
	dots := traceCells * 2
	var b strings.Builder
	for c := range traceCells {
		r := 0
		for dx := range 2 {
			col := c*2 + dx
			t := now.Add(-time.Duration(float64(traceWindow) * float64(dots-1-col) / float64(dots-1)))
			v := 0.0
			for _, e := range ev {
				d := t.Sub(e).Seconds() / traceSpread
				v = math.Max(v, math.Exp(-d*d))
			}
			h := 1 + int(math.Round(v*3)) // the baseline dot, and up to three more
			for dy := range h {
				r |= 1 << brailleBit[3-dy][dx]
			}
		}
		b.WriteRune(rune(0x2800 + r))
	}
	return st.Render(b.String())
}

// Activity: one line about what the selected session is doing now, read
// from its screen.

type activityMsg struct {
	key  sessKey
	text string
}

// readActivity reads the selected session's screen once, while its list is
// on screen; the activity tick calls it now and then.
func (m *Model) readActivity() tea.Cmd {
	h, s := m.selectedPair()
	if s == nil || h == nil || !h.online() || ended(*s) || m.modal != nil {
		return nil
	}
	key, c := sessKey{h.name(), s.ID}, h.conn
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		cctx, cancel := context.WithTimeout(bgCtx, 5*time.Second)
		defer cancel()
		data, cols, rows, err := c.Peek(cctx, key.id, peekBytes)
		if err != nil {
			return nil
		}
		return activityMsg{key: key, text: activityLine(renderScreen(data, cols, rows))}
	})
}

func (m *Model) onActivity(msg activityMsg) {
	h := m.hostByName(msg.key.host)
	if h == nil {
		return
	}
	found := false
	for _, s := range h.sessions {
		if s.ID == msg.key.id {
			found = true
			break
		}
	}
	if !found {
		return
	}
	a := m.sessionActivity(msg.key.host, msg.key.id)
	if msg.text != a.text {
		a.text, a.at = msg.text, m.now()
		m.activityAt = a.at
	}
	m.setSessionActivity(msg.key.host, msg.key.id, a)
}

type activity struct {
	text string
	at   time.Time // when it last changed, for its entrance
}

// chrome is text an agent always shows, which says nothing about its work.
// Tips count too: "⎿ Tip: …" under Claude Code's spinner, "Tip: …" in
// Codex. A tool's result under "⎿" says what the agent did, so it stays.
var chrome = regexp.MustCompile(`(?i)for shortcuts|bypass permissions|auto-accept|shift\+tab|^\s*[>❯›$#%]\s*$|^\s*\? |^\W*tip: `)

// activityLine is the line of a screen that best says what the agent is
// doing: the lowest line with words that is not a border, a prompt or a
// hint the agent always shows.
func activityLine(s *screenShot) string {
	if s == nil || s.blank {
		return ""
	}
	for y := s.bottom; y >= 0 && y < len(s.lines); y-- {
		// The line is what the session printed: it is cleaned to draw.
		text := strings.TrimSpace(strings.Map(func(r rune) rune {
			if r >= 0x2500 && r <= 0x257F { // box drawing
				return ' '
			}
			return r
		}, client.CleanLine(s.lines[y].String())))
		text = strings.Join(strings.Fields(text), " ")
		if text == "" || chrome.MatchString(text) {
			continue
		}
		letters := 0
		for _, r := range text {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				letters++
			}
		}
		if letters >= 4 && letters*2 >= len([]rune(text)) {
			return text
		}
	}
	return ""
}
