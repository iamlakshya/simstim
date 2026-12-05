package tui

import (
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// Session order, presentation and background alerts.

// rank orders sessions: needs input, then active (working, starting, live
// errored), idle, and ended.
func rank(s client.Session) int {
	if ended(s) {
		return 3
	}
	switch s.State {
	case api.StateNeedsInput:
		return 0
	case api.StateWorking, api.StateStarting, api.StateErrored:
		return 1
	case api.StateIdle:
		return 2
	default:
		return 3
	}
}

func sortSessions(list []client.Session) {
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := rank(list[i]), rank(list[j])
		if ri != rj {
			return ri < rj
		}
		if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
			return list[i].CreatedAt.After(list[j].CreatedAt)
		}
		return list[i].ID < list[j].ID
	})
}

// look is how a session's state is drawn: its glyph and its label. A
// working session's glyph is alive, and one that needs the user breathes.
// An ended session's look says how its agent ended (endLook).
func (m *Model) look(s client.Session) (glyph, label seg) {
	if s.DecoyUsed {
		return seg{glyphFail, sDanger}, seg{"decoy used", sDanger}
	}
	if ended(s) {
		return endLook(s)
	}
	switch s.State {
	case api.StateNeedsInput:
		return seg{glyphNeedsInput, m.breath(sWarning)}, seg{"needs input", sWarning}
	case api.StateWorking:
		return seg{m.working(s.ID), sKey}, seg{"working", sKey}
	case api.StateStarting:
		return seg{m.spinner(), sKey}, seg{"starting", sFaint}
	case api.StateErrored:
		return seg{glyphFail, sDanger}, seg{"errored", sDanger}
	case api.StateIdle:
		return seg{glyphIdle, sFaint}, seg{"idle", sFaint}
	}
	return seg{glyphIdle, sFaint}, seg{strings.ReplaceAll(s.State, "_", " "), sFaint}
}

// traceStyle colours a session's trace like its state: cyan for working,
// yellow for needs input, red for a live error, faint otherwise.
func traceStyle(s client.Session) lipgloss.Style {
	if s.DecoyUsed {
		return sDanger
	}
	switch s.State {
	case api.StateWorking:
		return sKey
	case api.StateNeedsInput:
		return sWarning
	case api.StateErrored:
		if !ended(s) {
			return sDanger
		}
		return sFaint
	default:
		return sFaint
	}
}

// homePath shows a path on h with its home folder as "~".
func homePath(h *hostConn, p string) string {
	if h == nil || h.info == nil || h.info.User == "" {
		return p
	}
	home := "/home/" + h.info.User
	if h.info.User == "root" {
		home = "/root"
	}
	if p == home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, home+"/"); ok {
		return "~/" + rest
	}
	return p
}

// since is when the session entered its state, for the age column.
func since(s client.Session) time.Time {
	if !s.Since.IsZero() {
		return s.Since
	}
	return s.CreatedAt
}

// alertNew raises a desktop notification (OSC 777) when a session starts to
// need the user while the terminal is in the background. The launcher draws
// the same news in its list; this is for when nobody is looking.
func (m *Model) alertNew(h *hostConn, list []client.Session) tea.Cmd {
	if m.focused || !h.loaded {
		return nil
	}
	before := map[string]string{}
	for _, s := range h.sessions {
		before[s.ID] = s.State
	}
	var b strings.Builder
	for _, s := range list {
		if s.State != api.StateNeedsInput || before[s.ID] == api.StateNeedsInput {
			continue
		}
		body := s.Name + " needs you"
		if s.Reason != "" {
			body += ": " + s.Reason
		}
		b.WriteString("\x1b]777;notify;" + client.OSCText(brand.DisplayName+" · "+h.name()) + ";" + client.OSCText(body) + "\x1b\\")
	}
	if b.Len() == 0 {
		return nil
	}
	return tea.Raw(b.String())
}
