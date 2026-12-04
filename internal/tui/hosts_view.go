package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/render"
)

// Hosts.

func (m *Model) hostsView(cw int) listView {
	hints := make([]hint, 0, 5)
	hints = m.appendCmdHint(hints, "host: open", "open")
	if jp := jumpKeysLabel(m.claimedKeys()); jp != "" {
		hints = append(hints, hint{jp, "jump"})
	}
	hints = m.appendCmdHint(hints, "host: add", "add host")
	hints = m.appendCmdHint(hints, "view: commands", "commands")
	hints = m.appendCmdHint(hints, "view: shortcuts", "keys")
	v := listView{
		crumb: sFaint.Render("hosts"),
		facts: m.needFacts(sFaint.Render(plural(len(m.hosts), "host", "hosts"))),
		hints: hints,
	}
	vh := m.visibleHosts()
	nameW := 8
	for _, h := range vh {
		nameW = max(nameW, cells(h.name()))
	}
	nameW = min(nameW, max(cw/4, 8))
	rttW := hostRight
	for _, h := range vh {
		if h.online() {
			rttW = max(rttW, cells(h.rtt.text()))
		}
	}
	v.listed, v.top, v.sel = true, m.hostTop, m.hostSel
	for i := m.hostTop; i < len(vh) && i < m.hostTop+m.listRoom(); i++ {
		v.rows = append(v.rows, marker(i == m.hostSel)+m.hostRow(vh[i], i+1, i == m.hostSel, cw-2, nameW, rttW))
	}
	if h := m.selectedHost(); h != nil {
		v.detail = "  " + m.hostDetail(h, cw-2)
	}
	return v
}

// needFacts adds "1 needs you" to the facts, in yellow, when it is so.
func (m *Model) needFacts(facts string) string {
	if n := m.needYou(); n > 0 {
		return facts + sFaint.Render(dot) + sWarning.Render(fmt.Sprintf("%d needs you", n))
	}
	return facts
}

// hostRight is the narrowest round-trip column of the hosts list. The
// column grows to fit the widest round trip that it shows.
const hostRight = 6

// hostRow is one host in the list: its state, its name, its sessions, its
// round trip in a column rttW cells wide, and its trace.
func (m *Model) hostRow(h *hostConn, n int, selected bool, cw, nameW, rttW int) string {
	detailW := cw - 4 - nameW - 2 - 2 - rttW - 2 - traceCells
	glyph := seg{glyphOnline, sSuccess}
	nameSt := sBold
	var detail []seg
	right := append([]seg{{strings.Repeat(" ", max(rttW-cells(h.rtt.text()), 0)), sPlain}}, h.rtt.segs()...)
	blank := []seg{{strings.Repeat(" ", rttW), sPlain}}
	switch h.status {
	case stConnecting:
		glyph, right = seg{m.spinner(), sAccent}, blank
		text := "connecting…"
		if len(h.sessions) > 0 {
			text = m.summaryText(h) + dot + "connecting…"
		}
		detail = []seg{{text, sFaint}}
		if !selected {
			detail = []seg{{m.shimmer(text), sPlain}}
		}
	case stOffline:
		glyph, nameSt, right = seg{glyphOffline, sFaint}, sFaint, blank
		detail = []seg{{"offline", sFaint}}
	case stFailed:
		glyph, right = seg{glyphFail, sDanger}, blank
		detail = []seg{{"not ready", sDanger}}
	default:
		detail = m.hostSummary(h, detailW)
	}
	used := 0
	for i := range detail {
		detail[i].s = trunc(detail[i].s, detailW-used)
		used += cells(detail[i].s)
	}
	name := nameSegs(h.name(), nameW, nameSt, "")
	segs := make([]seg, 0, 10+len(name)+len(detail)+len(right))
	segs = append(segs, gutter(n), seg{" ", sPlain}, glyph, seg{" ", sPlain})
	segs = append(segs, name...)
	segs = append(segs, seg{"  ", sPlain})
	segs = append(segs, detail...)
	segs = append(segs, seg{strings.Repeat(" ", max(detailW-used, 0)), sPlain}, seg{"  ", sPlain})
	segs = append(segs, right...)
	segs = append(segs, seg{"  ", sPlain}, seg{m.hostTrace(h), sPlain})
	return listRow(selected, segs...)
}

// hostTrace is the precomputed trace of all of a host's sessions together.
func (m *Model) hostTrace(h *hostConn) string {
	ev := m.hostTraces[h.name()]
	st := sFaint
	if h.online() && len(ev) > 0 {
		st = sAccent
	}
	return m.traceEvents(ev, st)
}

// summaryText is a host's sessions in a few words: "4 sessions".
func (m *Model) summaryText(h *hostConn) string {
	if len(h.sessions) == 0 {
		return "no sessions"
	}
	return plural(len(h.sessions), "session", "sessions")
}

// hostSummary is the faint line about a host's sessions, wall level, sandbox
// room and free disk space; the count that needs the user stands out. On
// narrow screens it drops free disk space first, then sandbox room, then the
// wall level, then the session count so the waiting count stays whole
// (isolation spec 9.4, 14.2.6, 14.10.2).
func (m *Model) hostSummary(h *hostConn, w int) []seg {
	if !h.loaded && len(h.sessions) == 0 {
		return []seg{{"…", sFaint}}
	}
	out := []seg{{m.summaryText(h), sFaint}}
	used := cells(out[0].s)
	if need := m.needCount(h); need > 0 {
		needs := seg{fmt.Sprintf("%d needs you", need), sWarning}
		if used+cells(dot+needs.s) > w {
			return []seg{needs}
		}
		out = append(out, seg{dot, sFaint}, needs)
		used += cells(dot + needs.s)
	}
	if hs, ok := hostHealthSeg(h); ok {
		if used+cells(dot+hs.s) <= w {
			out = append(out, seg{dot, sFaint}, hs)
			used += cells(dot + hs.s)
		}
	}
	if ws, ok := hostWallSeg(h); ok {
		if used+cells(dot+ws.s) <= w {
			out = append(out, seg{dot, sFaint}, ws)
			used += cells(dot + ws.s)
		}
	}
	if rs, ok := hostRoomSeg(h); ok {
		if used+cells(dot+rs.s) <= w {
			out = append(out, seg{dot, sFaint}, rs)
			used += cells(dot + rs.s)
		}
	}
	if h.info != nil && h.info.DiskFree > 0 {
		room := render.FormatBytes(h.info.DiskFree) + " free"
		if used+cells(dot+room) <= w {
			out = append(out, seg{dot, sFaint}, seg{room, sFaint})
		}
	}
	return out
}

// hostRoomSeg returns the host's live sandbox room from host.facts, or "full"
// in yellow when the host reports session memory with no room left (isolation
// spec 14.10.2).
func hostRoomSeg(h *hostConn) (seg, bool) {
	if h == nil || h.facts == nil || (h.facts.MemForSessions <= 0 && h.facts.Room <= 0) {
		return seg{}, false
	}
	if h.factsStale {
		if h.facts.Room <= 0 {
			return seg{"full (stale)", sWarning}, true
		}
		return seg{render.FormatBytes(h.facts.Room) + " room (stale)", sWarning}, true
	}
	if h.facts.Room <= 0 {
		return seg{"full", sWarning}, true
	}
	return seg{render.FormatBytes(h.facts.Room) + " room", sFaint}, true
}

// hostWallNow returns the strongest usable wall level reported by h's live
// doctor info (or "" when the host has not answered or reported no probes).
func hostWallNow(h *hostConn) string {
	if h == nil || h.info == nil {
		return ""
	}
	if h.info.Sandbox != nil {
		now, _ := api.LevelsFor(*h.info.Sandbox, api.RuntimeStatus{})
		return now
	}
	if len(h.info.Walls) == 0 {
		return ""
	}
	best := api.LevelNone
	for _, w := range h.info.Walls {
		if w.OK && api.WallLevelRank(w.Level) > api.WallLevelRank(best) {
			best = w.Level
		}
	}
	return best
}

func hostHealthSeg(h *hostConn) (seg, bool) {
	if h == nil || h.info == nil || len(h.info.Health) == 0 {
		return seg{}, false
	}
	summary := client.FormatHealthSummary(h.info.Health)
	if summary == "" {
		return seg{}, false
	}
	st := sWarning
	for _, it := range h.info.Health {
		if it.Severity == api.HealthBlocksNew {
			st = sDanger
			break
		}
	}
	return seg{summary, st}, true
}

// hostWallSeg returns the host row's wall tag (current level or floor), styled
// yellow when only process/none is available or when the host fell below its
// saved wall floor (isolation spec 9.4, 14.2.6).
func hostWallSeg(h *hostConn) (seg, bool) {
	floor := api.CleanText(h.host.WallFloor, 20)
	now := hostWallNow(h)
	switch {
	case now != "" && floor != "" && api.WallLevelRank(now) < api.WallLevelRank(floor):
		return seg{now + " (<" + floor + ")", sWarning}, true
	case now != "":
		st := sFaint
		if api.WallLevelRank(now) <= api.WallLevelRank(api.LevelProcess) {
			st = sWarning
		}
		return seg{now, st}, true
	case floor != "":
		st := sFaint
		if api.WallLevelRank(floor) <= api.WallLevelRank(api.LevelProcess) {
			st = sWarning
		}
		return seg{floor, st}, true
	default:
		return seg{}, false
	}
}

// needCount returns h's cached count of sessions that need the user.
func (m *Model) needCount(h *hostConn) int {
	n, _ := m.sessionCounts(h)
	return n
}

// hostState is the facts at the right of a host's sessions. Online, they
// are its round trip, its sessions and who needs you, in at most w cells
// when they can be: the session count goes first, then the slow round trip.
func (m *Model) hostState(h *hostConn, w int) string {
	switch h.status {
	case stConnecting:
		return sAccent.Render(m.spinner()) + " " + m.shimmer("connecting")
	case stOffline:
		return sFaint.Render("offline")
	case stFailed:
		return sDanger.Render("not ready")
	default:
		// Online: below.
	}
	var need string
	if n := m.needCount(h); n > 0 {
		need = sWarning.Render(fmt.Sprintf("%d needs you", n))
	}
	count := sFaint.Render(plural(len(h.sessions), "session", "sessions"))
	rtt, short := renderSegs(h.rtt.segs()), ""
	if h.rtt.n > 0 {
		short = sFaint.Render(fmtLatency(h.rtt.mid))
	}
	for _, f := range [][]string{{rtt, count, need}, {rtt, need}, {short, need}, {need}} {
		if facts := joinFacts(f...); cells(facts) <= w {
			return facts
		}
	}
	return ""
}

// joinFacts joins the facts that are not empty with faint dots.
func joinFacts(facts ...string) string {
	var out []string
	for _, f := range facts {
		if f != "" {
			out = append(out, f)
		}
	}
	return strings.Join(out, sFaint.Render(dot))
}

// hostDetail is the line under the hosts: how it is reached, its SSH route,
// whether it is trusted, and what it is.
func (m *Model) hostDetail(h *hostConn, cw int) string {
	target := h.host.Target()
	if h.host.SSH != "" {
		target = "ssh " + h.host.SSH
	}
	parts := []string{target}
	if r := h.routeText(); r != "" {
		parts = append(parts, r)
	}
	trust := "untrusted"
	if h.host.Trusted {
		trust = "trusted"
	}
	parts = append(parts, trust)
	if len(h.host.Labels) > 0 {
		lkeys := make([]string, 0, len(h.host.Labels))
		for k := range h.host.Labels {
			lkeys = append(lkeys, k)
		}
		sort.Strings(lkeys)
		labels := make([]string, 0, len(lkeys))
		for _, k := range lkeys {
			labels = append(labels, api.CleanText(k+"="+h.host.Labels[k], 60))
		}
		parts = append(parts, strings.Join(labels, ", "))
	}
	floor := api.CleanText(h.host.WallFloor, 20)
	now := hostWallNow(h)
	switch {
	case now != "" && floor != "" && now != floor:
		parts = append(parts, now+" (floor "+floor+")")
	case floor != "":
		parts = append(parts, "floor "+floor)
	case now != "":
		parts = append(parts, now)
	}
	if h.infoStale {
		parts = append(parts, "info stale")
	}
	if i := h.info; i != nil {
		if summary := client.FormatHealthSummary(i.Health); summary != "" {
			parts = append(parts, summary)
		}
		for _, s := range []string{i.Distro, plural(i.CPUs, "CPU", "CPUs")} {
			if s != "" && !strings.HasPrefix(s, "0 ") {
				parts = append(parts, s)
			}
		}
		names := make([]string, 0, len(i.Agents))
		for k := range i.Agents {
			names = append(names, k)
		}
		sort.Strings(names)
		if len(names) > 0 {
			parts = append(parts, strings.Join(names, ", "))
		}
	}
	return sFaint.Render(trunc(strings.Join(parts, dot), cw))
}

func (m *Model) visibleHosts() []*hostConn { return m.hosts }

// selectedHost is the host in play: the one picked in the hosts list, or
// the one whose sessions are shown. It is nil on the list of every host.
func (m *Model) selectedHost() *hostConn {
	if m.screen == scrSessions {
		return m.hostByName(m.cur)
	}
	vh := m.visibleHosts()
	if m.hostSel < 0 || m.hostSel >= len(vh) {
		return nil
	}
	return vh[m.hostSel]
}
